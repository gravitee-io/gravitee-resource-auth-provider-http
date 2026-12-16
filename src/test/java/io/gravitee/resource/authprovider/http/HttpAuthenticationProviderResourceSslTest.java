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
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.gravitee.el.TemplateContext;
import io.gravitee.el.TemplateEngine;
import io.gravitee.gateway.api.ExecutionContext;
import io.gravitee.node.api.Node;
import io.gravitee.node.vertx.client.ssl.KeyStore;
import io.gravitee.node.vertx.client.ssl.TrustStore;
import io.gravitee.resource.api.AbstractConfigurableResource;
import io.gravitee.resource.authprovider.api.Authentication;
import io.gravitee.resource.authprovider.http.configuration.HttpAuthenticationProviderResourceConfiguration;
import io.vertx.core.Vertx;
import io.vertx.core.http.ClientAuth;
import io.vertx.core.http.HttpServer;
import io.vertx.core.http.HttpServerOptions;
import io.vertx.core.http.HttpServerRequest;
import io.vertx.core.net.SelfSignedCertificate;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.slf4j.LoggerFactory;
import org.springframework.context.ApplicationContext;

/**
 * Starts the resource against HTTPS authentication servers whose certificates are self-signed and issued for
 * {@code localhost} only, and checks which SSL settings the HTTP client really uses. The certificates are generated for
 * each run: one for the servers, one the resource presents as its client certificate.
 */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class HttpAuthenticationProviderResourceSslTest {

    private static final String WARNING = "the authentication server certificate is not fully verified";
    private static final ObjectMapper MAPPER = new ObjectMapper().configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);

    private static SelfSignedCertificate serverCertificate;
    private static SelfSignedCertificate clientCertificate;

    private Vertx vertx;
    private HttpServer httpsServer;
    private HttpServer mutualTlsServer;
    private HttpServer httpServer;
    private final AtomicInteger received = new AtomicInteger();
    private ListAppender<ILoggingEvent> logs;
    private HttpAuthenticationProviderResource resource;

    @BeforeAll
    static void createCertificates() {
        serverCertificate = SelfSignedCertificate.create("localhost");
        clientCertificate = SelfSignedCertificate.create("client");
    }

    @AfterAll
    static void deleteCertificates() {
        serverCertificate.delete();
        clientCertificate.delete();
    }

    @BeforeEach
    void setUp() throws Exception {
        vertx = Vertx.vertx();
        httpsServer = listen(new HttpServerOptions().setSsl(true).setKeyCertOptions(serverCertificate.keyCertOptions()));
        mutualTlsServer =
            listen(
                new HttpServerOptions()
                    .setSsl(true)
                    .setKeyCertOptions(serverCertificate.keyCertOptions())
                    .setClientAuth(ClientAuth.REQUIRED)
                    .setTrustOptions(clientCertificate.trustOptions())
            );
        httpServer = listen(new HttpServerOptions());

        logs = new ListAppender<>();
        logs.start();
        logger().addAppender(logs);
    }

    @AfterEach
    void tearDown() throws Exception {
        logger().detachAppender(logs);
        if (resource != null) {
            resource.stop();
        }
        vertx.close().toCompletionStage().toCompletableFuture().get(10, TimeUnit.SECONDS);
    }

    @Nested
    class Configuration {

        @ParameterizedTest(name = "ssl block: [{0}]")
        @ValueSource(strings = { "", ",\"ssl\":null", ",\"ssl\":{}" })
        void should_verify_certificate_and_hostname_by_default(String ssl) throws Exception {
            var configuration = MAPPER.readValue(
                "{\"url\":\"https://localhost\"" + ssl + "}",
                HttpAuthenticationProviderResourceConfiguration.class
            );

            assertThat(configuration.getSslOptions().isTrustAll()).isFalse();
            assertThat(configuration.getSslOptions().isHostnameVerifier()).isTrue();
        }

        @Test
        void should_keep_explicit_ssl_settings() throws Exception {
            var configuration = MAPPER.readValue(
                "{\"url\":\"https://localhost\"" + ssl(true, false, "") + "}",
                HttpAuthenticationProviderResourceConfiguration.class
            );

            assertThat(configuration.getSslOptions().isTrustAll()).isTrue();
            assertThat(configuration.getSslOptions().isHostnameVerifier()).isFalse();
        }
    }

    @Nested
    class Without_ssl_settings {

        @ParameterizedTest(name = "ssl block: [{0}]")
        @ValueSource(strings = { "", ",\"ssl\":null" })
        void should_refuse_an_untrusted_authentication_server(String ssl) throws Exception {
            start(httpsUrl(httpsServer, "localhost"), ssl);

            assertThat(authenticate()).isEmpty();
            assertThat(received).hasValue(0);
        }

        @Test
        void should_not_log_a_warning() throws Exception {
            start(httpsUrl(httpsServer, "localhost"), "");

            assertThat(warnings()).isEmpty();
        }

        @Test
        void should_still_reach_an_http_authentication_server() throws Exception {
            start(httpUrl(), "");

            assertThat(authenticate()).isPresent();
            assertThat(received).hasValue(1);
        }
    }

    @Nested
    class With_a_trust_store {

        @Test
        void should_reach_the_trusted_authentication_server() throws Exception {
            start(httpsUrl(httpsServer, "localhost"), ssl(false, true, trustStore()));

            assertThat(authenticate()).isPresent();
            assertThat(received).hasValue(1);
        }

        @Test
        void should_refuse_a_trusted_certificate_issued_for_another_host() throws Exception {
            // The certificate names localhost only: 127.0.0.1 is the same server under a name the certificate does not hold.
            start(httpsUrl(httpsServer, "127.0.0.1"), ssl(false, true, trustStore()));

            assertThat(authenticate()).isEmpty();
            assertThat(received).hasValue(0);
        }

        @Test
        void should_accept_another_host_name_when_hostname_verification_is_disabled() throws Exception {
            start(httpsUrl(httpsServer, "127.0.0.1"), ssl(false, false, trustStore()));

            assertThat(authenticate()).isPresent();
            assertThat(received).hasValue(1);
        }

        @Test
        void should_fail_to_start_with_a_trust_store_without_certificate() {
            String emptyTrustStore = ",\"trustStore\":{\"type\":\"PEM\"}";

            assertThatThrownBy(() -> start(urlWithSecrets(httpsServer), ssl(false, true, emptyTrustStore)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageEndingWith(" for localhost")
                .hasMessageNotContaining("s3cr3t")
                .hasCauseInstanceOf(TrustStore.TrustOptionsException.class);
        }

        @Test
        void should_fail_to_start_with_an_unreadable_trust_store() {
            // Vert.x 4 reads the certificate when the client is created: the resource does not start, nothing is sent.
            String unreadableTrustStore = ",\"trustStore\":{\"type\":\"PEM\",\"content\":\"not a certificate\"}";

            assertThatThrownBy(() -> start(httpsUrl(httpsServer, "localhost"), ssl(false, true, unreadableTrustStore)))
                .hasMessageContaining("BEGIN CERTIFICATE");
            assertThat(received).hasValue(0);
        }
    }

    @Nested
    class With_a_key_store {

        @Test
        void should_present_the_client_certificate_to_the_authentication_server() throws Exception {
            start(httpsUrl(mutualTlsServer, "localhost"), ssl(false, true, trustStore() + keyStore()));

            assertThat(authenticate()).isPresent();
            assertThat(received).hasValue(1);
        }

        @ParameterizedTest(name = "key store: [{0}]")
        @ValueSource(strings = { "{\"type\":\"PEM\"}", "{\"type\":\"PEM\",\"certContent\":\"a certificate\"}" })
        void should_fail_to_start_with_a_key_store_without_certificate_or_key(String keyStore) {
            assertThatThrownBy(() -> start(urlWithSecrets(mutualTlsServer), ssl(false, true, trustStore() + ",\"keyStore\":" + keyStore)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageEndingWith(" for localhost")
                .hasMessageNotContaining("s3cr3t")
                .hasCauseInstanceOf(KeyStore.KeyStoreCertOptionsException.class);
        }

        @Test
        void should_be_refused_by_a_server_requiring_a_client_certificate_without_key_store() throws Exception {
            start(httpsUrl(mutualTlsServer, "localhost"), ssl(false, true, trustStore()));

            assertThat(authenticate()).isEmpty();
            assertThat(received).hasValue(0);
        }
    }

    @Nested
    class With_explicit_ssl_settings {

        @Test
        void should_reach_the_authentication_server_when_trust_all_is_enabled() throws Exception {
            start(httpsUrl(httpsServer, "localhost"), ssl(true, false, ""));

            assertThat(authenticate()).isPresent();
            assertThat(received).hasValue(1);
        }

        @ParameterizedTest(name = "trustAll={0}, hostnameVerifier={1}")
        @CsvSource({ "true, false", "true, true", "false, false" })
        void should_warn_when_certificate_or_hostname_verification_is_disabled(boolean trustAll, boolean hostnameVerifier)
            throws Exception {
            start(httpsUrl(httpsServer, "localhost"), ssl(trustAll, hostnameVerifier, ""));

            assertThat(warnings()).singleElement().asString().contains("trustAll=" + trustAll, "hostnameVerifier=" + hostnameVerifier);
        }

        @Test
        void should_not_warn_with_secure_settings() throws Exception {
            start(httpsUrl(httpsServer, "localhost"), ssl(false, true, trustStore()));

            assertThat(warnings()).isEmpty();
        }

        @Test
        void should_not_warn_for_an_http_authentication_server() throws Exception {
            start(httpUrl(), ssl(true, false, ""));

            assertThat(warnings()).isEmpty();
        }
    }

    private HttpServer listen(HttpServerOptions options) throws Exception {
        return vertx
            .createHttpServer(options)
            .requestHandler(this::answer)
            .listen(0, "localhost")
            .toCompletionStage()
            .toCompletableFuture()
            .get(10, TimeUnit.SECONDS);
    }

    private void answer(HttpServerRequest request) {
        received.incrementAndGet();
        request.response().end("ok");
    }

    private String httpUrl() {
        return "http://localhost:" + httpServer.actualPort() + "/auth";
    }

    /** A URL holding credentials and a token, which must not end up in an error message. */
    private static String urlWithSecrets(HttpServer server) {
        return "https://user:s3cr3t@localhost:" + server.actualPort() + "/auth?token=s3cr3t";
    }

    private static String httpsUrl(HttpServer server, String host) {
        return "https://" + host + ":" + server.actualPort() + "/auth";
    }

    private static String ssl(boolean trustAll, boolean hostnameVerifier, String stores) {
        return ",\"ssl\":{\"trustAll\":" + trustAll + ",\"hostnameVerifier\":" + hostnameVerifier + stores + "}";
    }

    private static String trustStore() throws Exception {
        return ",\"trustStore\":{\"type\":\"PEM\",\"content\":" + pem(serverCertificate.certificatePath()) + "}";
    }

    private static String keyStore() throws Exception {
        return (
            ",\"keyStore\":{\"type\":\"PEM\",\"certContent\":" +
            pem(clientCertificate.certificatePath()) +
            ",\"keyContent\":" +
            pem(clientCertificate.privateKeyPath()) +
            "}"
        );
    }

    private static String pem(String path) throws Exception {
        return MAPPER.writeValueAsString(Files.readString(Path.of(path), StandardCharsets.UTF_8));
    }

    private void start(String url, String ssl) throws Exception {
        HttpAuthenticationProviderResourceConfiguration configuration = MAPPER.readValue(
            "{\"url\":\"" + url + "\",\"method\":\"POST\",\"condition\":\"{#authResponse.status == 200}\"" + ssl + "}",
            HttpAuthenticationProviderResourceConfiguration.class
        );

        resource = new HttpAuthenticationProviderResource();
        Field field = AbstractConfigurableResource.class.getDeclaredField("configuration");
        field.setAccessible(true);
        field.set(resource, configuration);

        ApplicationContext applicationContext = mock(ApplicationContext.class);
        when(applicationContext.getBean(Node.class)).thenReturn(mock(Node.class));
        when(applicationContext.getBean(Vertx.class)).thenReturn(vertx);
        resource.setApplicationContext(applicationContext);
        resource.start();
    }

    /** Returns the authenticated user, or empty when the resource reported a failure. */
    private Optional<Authentication> authenticate() throws Exception {
        CompletableFuture<Optional<Authentication>> result = new CompletableFuture<>();
        vertx.runOnContext(v ->
            resource.authenticate(
                "user",
                "password",
                executionContext(),
                authentication -> result.complete(Optional.ofNullable(authentication))
            )
        );
        return result.get(15, TimeUnit.SECONDS);
    }

    private static ExecutionContext executionContext() {
        TemplateEngine templateEngine = mock(TemplateEngine.class);
        when(templateEngine.getTemplateContext()).thenReturn(mock(TemplateContext.class));
        when(templateEngine.getValue(anyString(), eq(Boolean.class))).thenReturn(true);
        ExecutionContext executionContext = mock(ExecutionContext.class);
        when(executionContext.getTemplateEngine()).thenReturn(templateEngine);
        return executionContext;
    }

    private static Logger logger() {
        return (Logger) LoggerFactory.getLogger(HttpAuthenticationProviderResource.class);
    }

    private List<String> warnings() {
        return logs.list
            .stream()
            .filter(event -> event.getLevel() == Level.WARN)
            .map(ILoggingEvent::getFormattedMessage)
            .filter(message -> message.contains(WARNING))
            .toList();
    }
}
