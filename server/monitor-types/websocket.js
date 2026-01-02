const { MonitorType } = require("./monitor-type");
const { log, UP, DOWN } = require("../../src/util");
const dayjs = require("dayjs");
const { R } = require("redbean-node");
const { ConditionVariable } = require("../monitor-conditions/variables");
const { defaultStringOperators } = require("../monitor-conditions/operators");
const { ConditionExpressionGroup } = require("../monitor-conditions/expression");
const { evaluateExpressionGroup } = require("../monitor-conditions/evaluator");

/**
 * WebSocket Monitor Type - Revised Version
 * Monitors WebSocket connections for availability and response validation
 * Uses existing monitor fields to avoid database migration issues
 */
class WebSocketMonitorType extends MonitorType {
    name = "websocket";
    supportsConditions = true;

    conditionVariables = [
        new ConditionVariable("message", defaultStringOperators),
        new ConditionVariable("subprotocol", defaultStringOperators)
    ];

    /**
     * Parse WebSocket configuration from monitor fields
     * @param {Monitor} monitor Monitor instance
     * @returns {object} WebSocket configuration
     */
    parseWebSocketConfig(monitor) {
        const config = {
            url: null,
            subprotocol: null,
            message: null,
            expectedResponse: null
        };

        // Primary method: Try to use URL field as WebSocket URL
        if (monitor.url && (monitor.url.startsWith("ws://") || monitor.url.startsWith("wss://"))) {
            config.url = monitor.url;
        }

        // Secondary method: Use hostname/port if URL is not WebSocket
        if (!config.url) {
            if (monitor.hostname) {
                const protocol = monitor.port === 443 ? "wss" : "ws";
                const port = monitor.port && monitor.port !== 80 && monitor.port !== 443 ? `:${monitor.port}` : "";
                config.url = `${protocol}://${monitor.hostname}${port}`;
            }
        }

        // Parse WebSocket-specific configs from:
        // 1. Header field (JSON format)
        if (monitor.headers) {
            try {
                const headerData = JSON.parse(monitor.headers);
                if (headerData.websocketSubprotocol) {
                    config.subprotocol = headerData.websocketSubprotocol;
                }
                if (headerData.websocketMessage) {
                    config.message = headerData.websocketMessage;
                }
                if (headerData.websocketExpectedResponse) {
                    config.expectedResponse = headerData.websocketExpectedResponse;
                }
                if (!config.url && headerData.websocketUrl) {
                    config.url = headerData.websocketUrl;
                }
            } catch (e) {
                // Not a JSON format, ignore
            }
        }

        // 2. Body field (simple format)
        if (monitor.body && !config.message) {
            // If body doesn't look like a typical HTTP body, treat it as WebSocket message
            if (!monitor.body.includes("=") && !monitor.body.includes("{") && !monitor.body.includes("<")) {
                config.message = monitor.body;
            }
        }

        // 3. Keyword field as expected response
        if (monitor.keyword && !config.expectedResponse) {
            config.expectedResponse = monitor.keyword;
        }

        return config;
    }

    /**
     * @inheritdoc
     */
    async check(monitor, heartbeat, server) {
        const startTime = dayjs().valueOf();
        let websocket = null;
        let messageReceived = "";
        let connected = false;

        try {
            // Parse WebSocket configuration
            const config = this.parseWebSocketConfig(monitor);

            // Validate URL
            if (!config.url) {
                throw new Error("WebSocket URL is required. Please provide a ws:// or wss:// URL in the URL field.");
            }

            // Connect with timeout
            const connectResult = await this.connectWithTimeout(config.url, {
                subprotocols: config.subprotocol ? [config.subprotocol] : undefined,
                timeout: Math.min((monitor.interval || 20) * 1000 * 0.8, 30000)
            });

            websocket = connectResult.websocket;
            connected = true;

            // Calculate connection time as ping
            heartbeat.ping = dayjs().valueOf() - startTime;

            // Send test message if configured
            if (config.message) {
                websocket.send(config.message);

                // Wait for response
                const responseTimeout = 5000;
                const responsePromise = new Promise((resolve) => {
                    const timer = setTimeout(() => {
                        websocket.close();
                        resolve(null);
                    }, responseTimeout);

                    websocket.onmessage = (event) => {
                        clearTimeout(timer);
                        messageReceived = event.data;
                        websocket.close();
                        resolve(event.data);
                    };
                });

                await responsePromise;
            } else {
                // No message to send, close immediately
                websocket.close();
            }

            // Evaluate conditions
            const conditions = ConditionExpressionGroup.fromMonitor(monitor);
            let conditionsResult = true;

            if (conditions) {
                const data = {
                    message: messageReceived,
                    subprotocol: config.subprotocol || ""
                };
                conditionsResult = evaluateExpressionGroup(conditions, data);
            }

            // Check expected response if configured
            if (config.expectedResponse && messageReceived) {
                conditionsResult = conditionsResult && messageReceived.includes(config.expectedResponse);
            }

            // Set status based on results
            if (conditionsResult) {
                heartbeat.status = UP;
                heartbeat.msg = "WebSocket connected" +
                    (messageReceived ? ", message received" : "") +
                    (config.expectedResponse ? ", validation passed" : "");
            } else {
                heartbeat.status = DOWN;
                heartbeat.msg = "WebSocket connected but validation failed";
            }

        } catch (error) {
            log.error("websocket", error.message);
            heartbeat.status = DOWN;
            heartbeat.msg = error.message;
            heartbeat.ping = 0;
        } finally {
            // Clean up WebSocket connection
            if (websocket && connected) {
                try {
                    websocket.close();
                } catch (closeError) {
                    log.warn("websocket", "Error closing WebSocket: " + closeError.message);
                }
            }
        }
    }

    /**
     * Connect to WebSocket with timeout
     * @param {string} url WebSocket URL
     * @param {object} options Connection options
     * @param {string[]} options.subprotocols Subprotocols
     * @param {number} options.timeout Connection timeout in milliseconds
     * @returns {Promise<{websocket: WebSocket}>}
     */
    connectWithTimeout(url, options = {}) {
        return new Promise((resolve, reject) => {
            let websocket;
            let connected = false;

            const timeoutId = setTimeout(() => {
                if (!connected && websocket) {
                    websocket.close();
                    reject(new Error("WebSocket connection timeout"));
                }
            }, options.timeout || 30000);

            try {
                // Create WebSocket connection
                const wsOptions = {};
                if (options.subprotocols && options.subprotocols.length > 0) {
                    wsOptions.protocols = options.subprotocols;
                }

                websocket = new WebSocket(url, wsOptions);

                websocket.onopen = () => {
                    connected = true;
                    clearTimeout(timeoutId);
                    resolve({ websocket });
                };

                websocket.onerror = (error) => {
                    clearTimeout(timeoutId);
                    reject(new Error(`WebSocket connection failed: ${error.type || "Unknown error"}`));
                };

                websocket.onclose = (event) => {
                    if (!connected) {
                        clearTimeout(timeoutId);
                        reject(new Error(`WebSocket connection closed unexpectedly: ${event.code} - ${event.reason || "No reason provided"}`));
                    }
                };

            } catch (error) {
                clearTimeout(timeoutId);
                reject(new Error("Failed to create WebSocket: " + error.message));
            }
        });
    }

    /**
     * Get WebSocket specific settings for UI
     * @returns {object} Settings object for UI configuration
     */
    getSettings() {
        return {
            urlPlaceholder: "ws://localhost:8080 or wss://example.com",
            urlDescription: "WebSocket URL (ws:// or wss://)",
            headersDescription: "JSON with: {\"websocketSubprotocol\":\"chat\",\"websocketMessage\":\"ping\",\"websocketExpectedResponse\":\"pong\"}",
            bodyPlaceholder: "Optional message to send after connection",
            keywordPlaceholder: "Optional expected response text"
        };
    }
}

module.exports = WebSocketMonitorType;