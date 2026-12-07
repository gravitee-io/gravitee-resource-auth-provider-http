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

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import io.gravitee.el.TemplateContext;
import io.gravitee.el.TemplateEngine;
import io.gravitee.gateway.api.ExecutionContext;
import io.gravitee.node.api.Node;
import io.gravitee.resource.api.AbstractConfigurableResource;
import io.gravitee.resource.authprovider.api.Authentication;
import io.gravitee.resource.authprovider.http.configuration.HttpAuthenticationProviderResourceConfiguration;
import io.gravitee.resource.authprovider.http.configuration.HttpHeader;
import io.vertx.core.Vertx;
import io.vertx.core.http.HttpServer;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.context.ApplicationContext;

/**
 * The body is resolved from a template that can hold the caller's credentials: whatever characters they contain, the
 * authentication server must receive exactly one request carrying the whole body.
 */
class HttpAuthenticationProviderResourceBodyLengthTest {

    private static final String BODY_TEMPLATE = "{#password}";
    private static final String HEADER_TEMPLATE = "{#username}";

    private record ReceivedRequest(String uri, String contentLength, String body) {}

    private Vertx vertx;
    private HttpServer server;
    private final List<ReceivedRequest> received = new CopyOnWriteArrayList<>();
    private String resolvedBody;
    private String resolvedHeader;

    @BeforeEach
    void setUp() throws Exception {
        vertx = Vertx.vertx();
        // Vert.x servers keep HTTP/1.1 connections alive and serve pipelined requests, as most authentication servers do.
        server =
            vertx
                .createHttpServer()
                .requestHandler(request ->
                    request
                        .body()
                        .onSuccess(body -> {
                            received.add(
                                new ReceivedRequest(
                                    request.uri(),
                                    request.getHeader("Content-Length"),
                                    body.toString(StandardCharsets.UTF_8)
                                )
                            );
                            request.response().end("ok");
                        })
                )
                .listen(0, "localhost")
                .toCompletionStage()
                .toCompletableFuture()
                .get(10, TimeUnit.SECONDS);
    }

    @AfterEach
    void tearDown() throws Exception {
        vertx.close().toCompletionStage().toCompletableFuture().get(10, TimeUnit.SECONDS);
    }

    @Test
    void should_not_create_a_second_request_from_multibyte_password() throws Exception {
        // Each 'é' takes one more byte than its length in chars: as many of them as the request to smuggle has chars.
        String smuggled = "GET /smuggled HTTP/1.1\r\nHost: localhost\r\n\r\n";
        String password = "é".repeat(smuggled.length()) + smuggled;
        HttpAuthenticationProviderResource resource = startedResource(password, null);

        Optional<Authentication> authentication = authenticate(resource);

        assertThat(authentication).isPresent();
        Thread.sleep(500);
        assertThat(received).extracting(ReceivedRequest::uri).containsExactly("/auth");
        assertThat(received.get(0).body()).isEqualTo(password);
        resource.stop();
    }

    @Test
    void should_send_content_length_in_bytes() throws Exception {
        String password = "pässwörd-€";
        HttpAuthenticationProviderResource resource = startedResource(password, null);

        authenticate(resource);

        assertThat(received).hasSize(1);
        assertThat(received.get(0).contentLength()).isEqualTo(Integer.toString(password.getBytes(StandardCharsets.UTF_8).length));
        assertThat(received.get(0).body()).isEqualTo(password);
        resource.stop();
    }

    @Test
    void should_send_ascii_body_unchanged() throws Exception {
        String body = "{\"username\":\"admin\",\"password\":\"secret\"}";
        HttpAuthenticationProviderResource resource = startedResource(body, null);

        authenticate(resource);

        assertThat(received).hasSize(1);
        assertThat(received.get(0).contentLength()).isEqualTo(Integer.toString(body.length()));
        assertThat(received.get(0).body()).isEqualTo(body);
        resource.stop();
    }

    @Test
    void should_not_inject_headers_from_templated_header_value() throws Exception {
        HttpAuthenticationProviderResource resource = startedResource("body", "user\r\nX-Injected: true");

        Optional<Authentication> authentication = authenticate(resource);

        // Vert.x rejects the header value: the attempt fails, nothing is sent.
        assertThat(authentication).isEmpty();
        assertThat(received).isEmpty();
        resource.stop();
    }

    @Test
    void should_ignore_a_configured_content_length() throws Exception {
        String body = "{\"username\":\"admin\",\"password\":\"secret\"}";
        HttpAuthenticationProviderResource resource = startedResource(body, "Content-Length", "3");

        authenticate(resource);

        assertThat(received).hasSize(1);
        assertThat(received.get(0).contentLength()).isEqualTo(Integer.toString(body.length()));
        assertThat(received.get(0).body()).isEqualTo(body);
        resource.stop();
    }

    /** Returns the authenticated user, or empty when the resource reported a failure. */
    private Optional<Authentication> authenticate(HttpAuthenticationProviderResource resource) throws Exception {
        CompletableFuture<Optional<Authentication>> result = new CompletableFuture<>();
        vertx.runOnContext(v ->
            resource.authenticate(
                "user",
                "password",
                executionContext(),
                authentication -> result.complete(Optional.ofNullable(authentication))
            )
        );
        return result.get(10, TimeUnit.SECONDS);
    }

    private ExecutionContext executionContext() {
        TemplateEngine templateEngine = mock(TemplateEngine.class);
        when(templateEngine.getTemplateContext()).thenReturn(mock(TemplateContext.class));
        when(templateEngine.getValue(anyString(), eq(Boolean.class))).thenReturn(true);
        when(templateEngine.getValue(BODY_TEMPLATE, String.class)).thenReturn(resolvedBody);
        when(templateEngine.convert(HEADER_TEMPLATE)).thenReturn(resolvedHeader);
        ExecutionContext executionContext = mock(ExecutionContext.class);
        when(executionContext.getTemplateEngine()).thenReturn(templateEngine);
        return executionContext;
    }

    private HttpAuthenticationProviderResource startedResource(String resolvedBody, String resolvedHeader) throws Exception {
        return startedResource(resolvedBody, "X-User", resolvedHeader);
    }

    private HttpAuthenticationProviderResource startedResource(String resolvedBody, String headerName, String resolvedHeader)
        throws Exception {
        this.resolvedBody = resolvedBody;
        this.resolvedHeader = resolvedHeader;

        HttpAuthenticationProviderResourceConfiguration configuration = new HttpAuthenticationProviderResourceConfiguration();
        configuration.setUrl("http://localhost:" + server.actualPort() + "/auth");
        configuration.setMethod(io.gravitee.common.http.HttpMethod.POST);
        configuration.setBody(BODY_TEMPLATE);
        configuration.setCondition("{#authResponse.status == 200}");
        if (resolvedHeader != null) {
            HttpHeader header = new HttpHeader();
            header.setName(headerName);
            header.setValue(HEADER_TEMPLATE);
            configuration.setHeaders(List.of(header));
        }

        HttpAuthenticationProviderResource resource = new HttpAuthenticationProviderResource();
        Field field = AbstractConfigurableResource.class.getDeclaredField("configuration");
        field.setAccessible(true);
        field.set(resource, configuration);

        ApplicationContext applicationContext = mock(ApplicationContext.class);
        when(applicationContext.getBean(Node.class)).thenReturn(mock(Node.class));
        when(applicationContext.getBean(Vertx.class)).thenReturn(vertx);
        resource.setApplicationContext(applicationContext);
        resource.start();
        return resource;
    }
}
