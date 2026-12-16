/*
 * Copyright © 2015 The Gravitee team (http://gravitee.io)
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package io.gravitee.resource.authprovider.http;

import io.gravitee.common.utils.UUID;
import io.gravitee.el.TemplateEngine;
import io.gravitee.el.exceptions.ExpressionEvaluationException;
import io.gravitee.gateway.api.ExecutionContext;
import io.gravitee.gateway.api.handler.Handler;
import io.gravitee.node.api.Node;
import io.gravitee.node.api.utils.NodeUtils;
import io.gravitee.node.vertx.client.ssl.KeyStore;
import io.gravitee.node.vertx.client.ssl.SslOptions;
import io.gravitee.node.vertx.client.ssl.TrustStore;
import io.gravitee.plugin.mappers.SslOptionsMapper;
import io.gravitee.resource.authprovider.api.Authentication;
import io.gravitee.resource.authprovider.api.AuthenticationProviderResource;
import io.gravitee.resource.authprovider.http.configuration.HttpAuthenticationProviderResourceConfiguration;
import io.vertx.core.Future;
import io.vertx.core.Vertx;
import io.vertx.core.buffer.Buffer;
import io.vertx.core.http.*;
import io.vertx.core.net.ProxyOptions;
import io.vertx.core.net.ProxyType;
import java.net.URL;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicReference;
import lombok.CustomLog;
import org.springframework.beans.BeansException;
import org.springframework.context.ApplicationContext;
import org.springframework.context.ApplicationContextAware;
import org.springframework.core.env.Environment;

/**
 * @author David BRASSELY (david.brassely at graviteesource.com)
 * @author GraviteeSource Team
 */
@CustomLog
public class HttpAuthenticationProviderResource
    extends AuthenticationProviderResource<HttpAuthenticationProviderResourceConfiguration>
    implements ApplicationContextAware {

    private static final String HTTPS_SCHEME = "https";

    // Bounds the connections and the attempts waiting for one: an attempt beyond the queue fails as an authentication failure.
    static final int MAX_POOL_SIZE = 20;
    private static final int MAX_WAIT_QUEUE_SIZE = 1000;
    /** Bounds both opening a connection and waiting for a pooled one. */
    private static final int CONNECT_TIMEOUT = 10_000;

    // One client per resource, used from every event loop that serves a request: created in doStart(), closed in doStop().
    private final AtomicReference<HttpClient> httpClient = new AtomicReference<>();

    private ApplicationContext applicationContext;

    private String userAgent;

    private static final String TEMPLATE_VARIABLE = "authResponse";

    @Override
    protected void doStart() throws Exception {
        super.doStart();

        URL url = new URL(configuration().getUrl());

        int port = url.getPort() != -1 ? url.getPort() : (HTTPS_SCHEME.equals(url.getProtocol()) ? 443 : 80);

        // URI.getHost does not support '_' in the name, so we are using an intermediate URL to get the final host
        String host = url.getHost();

        HttpClientOptions httpClientOptions = new HttpClientOptions()
            .setDefaultPort(port)
            .setDefaultHost(host)
            .setIdleTimeout(60)
            .setConnectTimeout(CONNECT_TIMEOUT);

        if (configuration().isUseSystemProxy()) {
            httpClientOptions.setProxyOptions(getSystemProxyOptions());
        }

        // Use SSL connection if authorization schema is set to HTTPS
        if (HTTPS_SCHEME.equalsIgnoreCase(url.getProtocol())) {
            configureSsl(httpClientOptions, host);
        }

        userAgent = NodeUtils.userAgent(applicationContext.getBean(Node.class));
        HttpClient previous = httpClient.getAndSet(createHttpClient(applicationContext.getBean(Vertx.class), httpClientOptions));
        if (previous != null) {
            close(previous);
        }
    }

    private void configureSsl(HttpClientOptions httpClientOptions, String host) {
        SslOptions sslOptions = SslOptionsMapper.INSTANCE.map(configuration().getSslOptions());
        if (sslOptions.isTrustAll() || !sslOptions.isHostnameVerifier()) {
            log.warn(
                "HTTP authentication provider for {} is configured with trustAll={} and hostnameVerifier={}: the authentication server certificate is not fully verified",
                host,
                sslOptions.isTrustAll(),
                sslOptions.isHostnameVerifier()
            );
        }

        httpClientOptions.setSsl(true).setVerifyHost(sslOptions.isHostnameVerifier()).setTrustAll(sslOptions.isTrustAll());
        try {
            // Trust store: the authentication server certificate. Key store: the client certificate for mTLS.
            sslOptions.trustStore().flatMap(TrustStore::trustOptions).ifPresent(httpClientOptions::setTrustOptions);
            sslOptions.keyStore().flatMap(KeyStore::keyCertOptions).ifPresent(httpClientOptions::setKeyCertOptions);
        } catch (KeyStore.KeyStoreCertOptionsException | TrustStore.TrustOptionsException e) {
            // The host only: the configured URL can carry credentials or tokens, and a start failure is logged.
            throw new IllegalArgumentException(e.getMessage() + " for " + host, e);
        }
    }

    @Override
    protected void doStop() throws Exception {
        super.doStop();

        HttpClient client = httpClient.getAndSet(null);
        if (client != null) {
            close(client);
        }
    }

    private static void close(HttpClient client) {
        client.close().onFailure(throwable -> log.warn("Unable to close the HTTP client: {}", throwable.getMessage()));
    }

    @Override
    public void authenticate(String username, String password, ExecutionContext context, Handler<Authentication> handler) {
        HttpClient httpClient = this.httpClient.get();
        if (httpClient == null) {
            handleFailure(handler, new IllegalStateException("The HTTP authentication provider is not started"));
            return;
        }

        log.debug("Authenticate user requesting {}", configuration().getUrl());

        RequestOptions requestOpts = new RequestOptions()
            .setAbsoluteURI(configuration().getUrl())
            .setMethod(convert(configuration().getMethod()))
            .setConnectTimeout(CONNECT_TIMEOUT);

        final Future<HttpClientRequest> futureRequest = httpClient.request(requestOpts);
        futureRequest.onFailure(throwable -> handleFailure(handler, throwable));

        futureRequest.onSuccess(httpClientRequest -> {
            // Connection is made, lets continue.
            final Future<HttpClientResponse> futureResponse;
            try {
                futureResponse = send(httpClientRequest, username, password, context);
            } catch (RuntimeException e) {
                // e.g. a templated header value that Vert.x rejects: fail the attempt instead of leaving it pending.
                httpClientRequest.reset(0, e);
                handleFailure(handler, e);
                return;
            }

            futureResponse
                .onSuccess(httpResponse -> handleSuccess(context, handler, username, httpResponse))
                .onFailure(throwable -> handleFailure(handler, throwable));
        });
    }

    private Future<HttpClientResponse> send(
        HttpClientRequest httpClientRequest,
        String username,
        String password,
        ExecutionContext context
    ) {
        context.getTemplateEngine().getTemplateContext().setVariable("username", username);
        context.getTemplateEngine().getTemplateContext().setVariable("password", password);

        httpClientRequest.idleTimeout(30000L);
        httpClientRequest.headers().add(HttpHeaders.USER_AGENT, userAgent);
        httpClientRequest.headers().add("X-Gravitee-Request-Id", UUID.toString(UUID.random()));

        // Merge headers with those from configuration and apply templating
        if (configuration().getHeaders() != null) {
            configuration()
                .getHeaders()
                .forEach(header -> {
                    try {
                        String extValue = (header.getValue() != null) ? context.getTemplateEngine().convert(header.getValue()) : null;
                        if (extValue != null) {
                            httpClientRequest.putHeader(header.getName(), extValue);
                        }
                    } catch (ExpressionEvaluationException ex) {
                        // Do nothing
                    }
                });
        }

        // Vert.x sets the Content-Length from the encoded buffer: the body may hold multibyte characters, and a configured
        // value must not override it.
        httpClientRequest.headers().remove(HttpHeaders.CONTENT_LENGTH).remove(HttpHeaders.TRANSFER_ENCODING);

        String body = null;

        if (configuration().getBody() != null && !configuration().getBody().isEmpty()) {
            try {
                // Body can be dynamically resolved using el expression.
                body = context.getTemplateEngine().getValue(configuration().getBody(), String.class);
            } catch (ExpressionEvaluationException ex) {
                // Do nothing
            }
        }

        // Check the resolved body before trying to send it.
        if (body != null && !body.isEmpty()) {
            return httpClientRequest.send(Buffer.buffer(body));
        }
        return httpClientRequest.send();
    }

    /**
     * Clients are created as Vert.x shared clients, each under its own name so that they never share a pool: Vert.x 5.0
     * keeps a non-shared client registered on the close future of the context that created it even after {@code close()},
     * so the clients of every redeployed resource pile up until the node stops. A shared client is registered through a
     * nested close future that unregisters itself on close.
     * <p>
     * Fixed upstream in Vert.x 5.2: go back to plain non-shared clients when upgrading.
     */
    private static HttpClient createHttpClient(Vertx vertx, HttpClientOptions httpClientOptions) {
        return vertx.createHttpClient(
            new HttpClientOptions(httpClientOptions).setShared(true).setName("auth-provider-http-" + UUID.toString(UUID.random())),
            new PoolOptions().setHttp1MaxSize(MAX_POOL_SIZE).setMaxWaitQueueSize(MAX_WAIT_QUEUE_SIZE)
        );
    }

    private void handleSuccess(
        ExecutionContext context,
        Handler<Authentication> handler,
        String username,
        HttpClientResponse httpResponse
    ) {
        httpResponse.bodyHandler(body -> {
            TemplateEngine tplEngine = context.getTemplateEngine();

            // Put response into template variable for EL
            tplEngine.getTemplateContext().setVariable(TEMPLATE_VARIABLE, new AuthenticationResponse(httpResponse, body.toString()));

            try {
                boolean success = tplEngine.getValue(configuration().getCondition(), Boolean.class);
                if (success) {
                    handler.handle(new Authentication(username));
                } else {
                    handler.handle(null);
                }
            } catch (ExpressionEvaluationException e) {
                log.warn(e.getMessage());
                handler.handle(null);
            }
        });
    }

    private void handleFailure(Handler<Authentication> handler, Throwable throwable) {
        // The caller only sees a failed authentication: keep the cause, e.g. a rejected header or no connection available.
        log.warn("Unable to authenticate against {}: {}", configuration().getUrl(), throwable.toString());
        handler.handle(null);
    }

    private ProxyOptions getSystemProxyOptions() {
        Environment environment = applicationContext.getEnvironment();

        StringBuilder errors = new StringBuilder();
        ProxyOptions proxyOptions = new ProxyOptions();

        // System proxy must be well configured. Check that this is the case.
        if (environment.containsProperty("system.proxy.host")) {
            proxyOptions.setHost(environment.getProperty("system.proxy.host"));
        } else {
            errors.append("'system.proxy.host' ");
        }

        try {
            proxyOptions.setPort(Integer.parseInt(Objects.requireNonNull(environment.getProperty("system.proxy.port"))));
        } catch (Exception e) {
            errors.append("'system.proxy.port' [").append(environment.getProperty("system.proxy.port")).append("] ");
        }

        try {
            proxyOptions.setType(ProxyType.valueOf(environment.getProperty("system.proxy.type")));
        } catch (Exception e) {
            errors.append("'system.proxy.type' [").append(environment.getProperty("system.proxy.type")).append("] ");
        }

        proxyOptions.setUsername(environment.getProperty("system.proxy.username"));
        proxyOptions.setPassword(environment.getProperty("system.proxy.password"));

        if (errors.length() == 0) {
            return proxyOptions;
        } else {
            log.warn(
                "HTTP authentication provider requires a system proxy to be defined to call [{}] but some configurations are missing or not well defined: {}",
                configuration().getUrl(),
                errors
            );
            log.warn("Ignoring system proxy");
            return null;
        }
    }

    @Override
    public void setApplicationContext(ApplicationContext applicationContext) throws BeansException {
        this.applicationContext = applicationContext;
    }

    private HttpMethod convert(io.gravitee.common.http.HttpMethod httpMethod) {
        switch (httpMethod) {
            case CONNECT:
                return HttpMethod.CONNECT;
            case DELETE:
                return HttpMethod.DELETE;
            case GET:
                return HttpMethod.GET;
            case HEAD:
                return HttpMethod.HEAD;
            case OPTIONS:
                return HttpMethod.OPTIONS;
            case PATCH:
                return HttpMethod.PATCH;
            case POST:
                return HttpMethod.POST;
            case PUT:
                return HttpMethod.PUT;
            case TRACE:
                return HttpMethod.TRACE;
            case OTHER:
                return HttpMethod.valueOf("OTHER");
        }

        return null;
    }
}
