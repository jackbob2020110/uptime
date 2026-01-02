const { MonitorType } = require("./monitor-type");
const { UP, DOWN } = require("../../src/util");
const dayjs = require("dayjs");
const tls = require("tls");
const { checkCertificate } = require("../util-server");
const { R } = require("redbean-node");
const { ConditionVariable } = require("../monitor-conditions/variables");
const { defaultStringOperators, numberOperators } = require("../monitor-conditions/operators");
const { ConditionExpressionGroup } = require("../monitor-conditions/expression");
const { evaluateExpressionGroup } = require("../monitor-conditions/evaluator");

class CertificateMonitorType extends MonitorType {
    name = "certificate";
    supportsConditions = true;

    conditionVariables = [
        new ConditionVariable("daysRemaining", numberOperators),
        new ConditionVariable("valid", defaultStringOperators),
        new ConditionVariable("certType", defaultStringOperators)
    ];

    /**
     * @inheritdoc
     */
    async check(monitor, heartbeat, _server) {
        const startTime = dayjs().valueOf();
        let certInfo = null;

        try {
            // Parse domains from string (one per line)
            const domains = monitor.cert_domains ? 
                monitor.cert_domains.split('\n')
                    .map(domain => domain.trim())
                    .filter(domain => domain.length > 0) : 
                [];

            if (domains.length === 0) {
                throw new Error("No domains specified for certificate check");
            }

            // Prepare TLS options
            const tlsOptions = {
                port: monitor.cert_port || 443,
                servername: monitor.cert_sni || domains[0],
                rejectUnauthorized: false,
                timeout: (monitor.timeout || 20) * 1000
            };

            // Add client certificate if provided
            if (monitor.cert_client_cert && monitor.cert_client_key) {
                tlsOptions.cert = monitor.cert_client_cert;
                tlsOptions.key = monitor.cert_client_key;
            }

            let lastError = null;
            let successfulCheck = false;

            // Check each domain
            for (const domain of domains) {
                try {
                    tlsOptions.host = domain;
                    tlsOptions.servername = monitor.cert_sni || domain;

                    const socket = tls.connect(tlsOptions);

                    // Wait for connection
                    await new Promise((resolve, reject) => {
                        socket.once("secureConnect", resolve);
                        socket.once("error", reject);
                        socket.once("timeout", () => reject(new Error("Certificate check timeout")));
                    });

                    // Check certificate
                    certInfo = checkCertificate(socket);
                    socket.end();

                    // Validate certificate info
                    if (!certInfo || !certInfo.certInfo) {
                        throw new Error("Unable to retrieve certificate information");
                    }

                    const serverCert = certInfo.certInfo;
                    const daysRemaining = serverCert.daysRemaining;

                    if (daysRemaining === undefined || daysRemaining === null) {
                        throw new Error("Unable to determine certificate expiration date");
                    }

                    // Evaluate conditions
                    const conditions = ConditionExpressionGroup.fromMonitor(monitor);
                    let conditionsResult = true;

                    if (conditions) {
                        const data = {
                            daysRemaining,
                            valid: certInfo.valid ? "true" : "false",
                            certType: serverCert.certType || "unknown"
                        };
                        conditionsResult = evaluateExpressionGroup(conditions, data);
                    }

                    // Check if any certificate is expired or about to expire
                    let expiryDays = [];
                    if (monitor.cert_expiry_days) {
                        if (typeof monitor.cert_expiry_days === 'string') {
                            expiryDays = monitor.cert_expiry_days.split(',').map(day => {
                                const parsed = parseInt(day.trim());
                                return isNaN(parsed) ? 0 : parsed;
                            }).filter(day => day > 0);
                        } else if (Array.isArray(monitor.cert_expiry_days)) {
                            expiryDays = monitor.cert_expiry_days.map(day => {
                                const parsed = parseInt(day);
                                return isNaN(parsed) ? 0 : parsed;
                            }).filter(day => day > 0);
                        }
                    }
                    const isExpiring = expiryDays.length > 0 ? expiryDays.some(day => daysRemaining <= day) : false;

                    // Set status based on results
                    if (conditionsResult && !isExpiring) {
                        heartbeat.status = UP;
                        heartbeat.msg = `Certificate valid for ${domain} (${daysRemaining} days remaining)`;
                        successfulCheck = true;
                        
                        // Store certificate info for successful check
                        if (certInfo) {
                            // Extract only necessary certificate info to avoid circular references
                            const certData = {
                                valid: certInfo.valid,
                                subject: serverCert.subject,
                                issuer: serverCert.issuer,
                                daysRemaining: serverCert.daysRemaining,
                                validFrom: serverCert.valid_from,
                                validTo: serverCert.valid_to,
                                certType: serverCert.certType,
                                fingerprint: serverCert.fingerprint,
                                fingerprint256: serverCert.fingerprint256,
                                domain: domain,
                                checkedAt: new Date().toISOString()
                            };

                            await R.exec("INSERT OR REPLACE INTO monitor_tls_info (monitor_id, info_json) VALUES (?, ?)", [
                                monitor.id,
                                JSON.stringify(certData)
                            ]);
                        }
                        break; // Stop checking if one domain succeeds
                    } else {
                        lastError = new Error(`Certificate issue for ${domain}: ${isExpiring ? "Expiring soon" : "Condition check failed"}`);
                    }
                } catch (error) {
                    lastError = error;
                    // Continue to next domain
                }
            }

            if (!successfulCheck) {
                heartbeat.status = DOWN;
                heartbeat.msg = lastError ? `Certificate check failed: ${lastError.message}` : "All certificate checks failed";
                heartbeat.ping = 0;
            } else {
                heartbeat.ping = dayjs().valueOf() - startTime;
            }

        } catch (error) {
            heartbeat.status = DOWN;
            heartbeat.msg = `Certificate check failed: ${error.message}`;
            heartbeat.ping = 0;
        }
    }
}

module.exports = {
    CertificateMonitorType,
};