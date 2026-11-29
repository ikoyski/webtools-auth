package com.ikoyski.webtools.authserver.config;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;

@ExtendWith(MockitoExtension.class)
class McpClientRegistrationControllerTest {

    private static final String MCP_RESOURCE = "https://api.example.test/kanban-mcp/mcp";
    private static final String BACKEND_RESOURCE = "https://api.example.test/kanban-backend";
    private static final String HOMELAB_RESOURCE = "https://homelab-mcp.example.test/mcp";

    @Mock
    private RegisteredClientRepository clients;

    private final PasswordEncoder passwordEncoder = new BCryptPasswordEncoder();

    @Test
    void registersPublicPkceClientForCursorCallback() {
        McpClientRegistrationController controller = controller(true);
        Map<String, Object> request = Map.of(
                "client_name", "Cursor",
                "redirect_uris", List.of("https://www.cursor.com/agents/mcp/oauth/callback"),
                "grant_types", List.of("authorization_code"),
                "response_types", List.of("code"),
                "token_endpoint_auth_method", "none",
                "scope", "kanban.read kanban.write");

        ResponseEntity<Map<String, Object>> response = controller.register(request);

        assertEquals(HttpStatus.CREATED, response.getStatusCode());
        assertNotNull(response.getBody());
        assertNotNull(response.getBody().get("client_id"));
        assertNull(response.getBody().get("client_secret"));
        assertEquals("none", response.getBody().get("token_endpoint_auth_method"));

        ArgumentCaptor<RegisteredClient> captor = ArgumentCaptor.forClass(RegisteredClient.class);
        verify(clients).save(captor.capture());
        RegisteredClient registered = captor.getValue();
        assertEquals(ClientAuthenticationMethod.NONE, registered.getClientAuthenticationMethods().iterator().next());
        assertTrue(registered.getClientSettings().isRequireProofKey());
        assertTrue(registered.getClientSettings().isRequireAuthorizationConsent());
        assertEquals(Set.of("kanban.read", "kanban.write"), registered.getScopes());
        assertEquals(Set.of(AuthorizationGrantType.AUTHORIZATION_CODE), registered.getAuthorizationGrantTypes());
        assertEquals(Set.of("https://www.cursor.com/agents/mcp/oauth/callback"), registered.getRedirectUris());
        assertEquals(MCP_RESOURCE, registered.getClientSettings().getSetting(ClientSeeder.MCP_RESOURCE_SETTING));
        assertEquals(BACKEND_RESOURCE,
                registered.getClientSettings().getSetting(ClientSeeder.MCP_BACKEND_RESOURCE_SETTING));
    }

    @Test
    void registersGrokAsConfidentialClientWithOneTimeGeneratedSecret() {
        McpClientRegistrationController controller = controller(true);
        Map<String, Object> request = Map.of(
                "client_name", "Grok Kanban",
                "redirect_uris", List.of("https://grok.com/connectors-oauth-exchange-code/"),
                "grant_types", List.of("authorization_code", "refresh_token"),
                "response_types", List.of("code"),
                "token_endpoint_auth_method", "client_secret_post",
                "scope", "kanban.read kanban.write");

        ResponseEntity<Map<String, Object>> response = controller.register(request);

        assertEquals(HttpStatus.CREATED, response.getStatusCode());
        assertNotNull(response.getBody());
        String clientSecret = (String) response.getBody().get("client_secret");
        assertNotNull(clientSecret);
        assertEquals(0, response.getBody().get("client_secret_expires_at"));
        assertEquals("client_secret_post", response.getBody().get("token_endpoint_auth_method"));

        ArgumentCaptor<RegisteredClient> captor = ArgumentCaptor.forClass(RegisteredClient.class);
        verify(clients).save(captor.capture());
        RegisteredClient registered = captor.getValue();
        assertEquals(Set.of(ClientAuthenticationMethod.CLIENT_SECRET_POST),
                registered.getClientAuthenticationMethods());
        assertNotNull(registered.getClientSecret());
        assertTrue(passwordEncoder.matches(clientSecret, registered.getClientSecret()));
        assertTrue(registered.getClientSettings().isRequireProofKey());
        assertTrue(registered.getClientSettings().isRequireAuthorizationConsent());
        assertEquals(Set.of("kanban.read", "kanban.write"), registered.getScopes());
        assertEquals(Set.of(AuthorizationGrantType.AUTHORIZATION_CODE, AuthorizationGrantType.REFRESH_TOKEN),
                registered.getAuthorizationGrantTypes());
        assertEquals(java.time.Duration.ofDays(30), registered.getTokenSettings().getRefreshTokenTimeToLive());
        assertFalse(registered.getTokenSettings().isReuseRefreshTokens());
    }

    @Test
    void registersHomelabClientWithOnlyTheHomelabAudience() {
        McpClientRegistrationController controller = controller(true);
        Map<String, Object> request = Map.of(
                "client_name", "Homelab MCP",
                "redirect_uris", List.of("https://claude.ai/api/mcp/auth_callback"),
                "grant_types", List.of("authorization_code", "refresh_token"),
                "response_types", List.of("code"),
                "token_endpoint_auth_method", "none",
                "scope", "homelab.read");

        ResponseEntity<Map<String, Object>> response = controller.register(request);

        assertEquals(HttpStatus.CREATED, response.getStatusCode());
        ArgumentCaptor<RegisteredClient> captor = ArgumentCaptor.forClass(RegisteredClient.class);
        verify(clients).save(captor.capture());
        RegisteredClient registered = captor.getValue();
        assertEquals(Set.of("homelab.read"), registered.getScopes());
        assertEquals(HOMELAB_RESOURCE,
                registered.getClientSettings().getSetting(ClientSeeder.MCP_RESOURCE_SETTING));
        assertNull(registered.getClientSettings().getSetting(ClientSeeder.MCP_BACKEND_RESOURCE_SETTING));
        assertEquals(Set.of(AuthorizationGrantType.AUTHORIZATION_CODE, AuthorizationGrantType.REFRESH_TOKEN),
                registered.getAuthorizationGrantTypes());
        assertEquals(java.time.Duration.ofDays(30), registered.getTokenSettings().getRefreshTokenTimeToLive());
        assertFalse(registered.getTokenSettings().isReuseRefreshTokens());
    }


    @Test
    void rejectsRefreshOnlyAndUnsupportedGrantTypesAndOfflineAccessScope() {
        McpClientRegistrationController controller = controller(true);
        Map<String, Object> refreshOnlyRequest = Map.of(
                "redirect_uris", List.of("https://www.cursor.com/agents/mcp/oauth/callback"),
                "grant_types", List.of("refresh_token"),
                "scope", "kanban.read");
        Map<String, Object> unsupportedGrantRequest = Map.of(
                "redirect_uris", List.of("https://www.cursor.com/agents/mcp/oauth/callback"),
                "grant_types", List.of("authorization_code", "client_credentials"),
                "scope", "kanban.read");
        Map<String, Object> offlineScopeRequest = Map.of(
                "redirect_uris", List.of("https://www.cursor.com/agents/mcp/oauth/callback"),
                "scope", "kanban.read offline_access");

        assertEquals(HttpStatus.BAD_REQUEST, controller.register(refreshOnlyRequest).getStatusCode());
        assertEquals(HttpStatus.BAD_REQUEST, controller.register(unsupportedGrantRequest).getStatusCode());
        assertEquals(HttpStatus.BAD_REQUEST, controller.register(offlineScopeRequest).getStatusCode());
        verify(clients, never()).save(any());
    }

    @Test
    void rejectsMixedHomelabAndKanbanScopes() {
        McpClientRegistrationController controller = controller(true);
        Map<String, Object> request = Map.of(
                "redirect_uris", List.of("https://claude.ai/api/mcp/auth_callback"),
                "scope", "homelab.read kanban.read");

        ResponseEntity<Map<String, Object>> response = controller.register(request);

        assertEquals(HttpStatus.BAD_REQUEST, response.getStatusCode());
        verify(clients, never()).save(any());
    }

    @Test
    void registersGeminiHomelabCallbackAsDynamicRedirectClient() {
        McpClientRegistrationController controller = controller(true);
        Map<String, Object> request = Map.of(
                "client_name", "Gemini Homelab",
                "redirect_uris", List.of("https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-123"),
                "scope", "homelab.read");

        ResponseEntity<Map<String, Object>> response = controller.register(request);

        assertEquals(HttpStatus.CREATED, response.getStatusCode());
        ArgumentCaptor<RegisteredClient> captor = ArgumentCaptor.forClass(RegisteredClient.class);
        verify(clients).save(captor.capture());
        RegisteredClient registered = captor.getValue();
        assertEquals(HOMELAB_RESOURCE,
                registered.getClientSettings().getSetting(ClientSeeder.MCP_RESOURCE_SETTING));
        assertEquals(Boolean.TRUE,
                registered.getClientSettings().getSetting(ClientSeeder.GEMINI_DYNAMIC_REDIRECT_SETTING));
    }

    @Test
    void rejectsClientSecretPostForNonGrokCallback() {
        McpClientRegistrationController controller = controller(true);
        Map<String, Object> request = Map.of(
                "redirect_uris", List.of("https://www.cursor.com/agents/mcp/oauth/callback"),
                "token_endpoint_auth_method", "client_secret_post");

        ResponseEntity<Map<String, Object>> response = controller.register(request);

        assertEquals(HttpStatus.BAD_REQUEST, response.getStatusCode());
        verify(clients, never()).save(any());
    }

    @Test
    void registersClaudeCodeLoopbackCallbacksAsPublicHomelabPkceClients() {
        McpClientRegistrationController controller = controller(true);
        List<String> callbacks = List.of(
                "http://localhost:49152/callback",
                "http://127.0.0.1:61234/callback");

        for (String callback : callbacks) {
            Map<String, Object> request = Map.of(
                    "client_name", "Claude Code",
                    "redirect_uris", List.of(callback),
                    "grant_types", List.of("authorization_code"),
                    "response_types", List.of("code"),
                    "token_endpoint_auth_method", "none",
                    "scope", "homelab.read");

            ResponseEntity<Map<String, Object>> response = controller.register(request);
            assertEquals(HttpStatus.CREATED, response.getStatusCode());
            assertNotNull(response.getBody().get("client_id"));
            assertNull(response.getBody().get("client_secret"));
        }

        ArgumentCaptor<RegisteredClient> captor = ArgumentCaptor.forClass(RegisteredClient.class);
        verify(clients, times(2)).save(captor.capture());
        for (RegisteredClient registered : captor.getAllValues()) {
            assertEquals(ClientAuthenticationMethod.NONE,
                    registered.getClientAuthenticationMethods().iterator().next());
            assertTrue(registered.getClientSettings().isRequireProofKey());
            assertTrue(registered.getClientSettings().isRequireAuthorizationConsent());
            assertEquals(Set.of("homelab.read"), registered.getScopes());
            assertEquals(Set.of(AuthorizationGrantType.AUTHORIZATION_CODE),
                    registered.getAuthorizationGrantTypes());
            assertEquals(HOMELAB_RESOURCE,
                    registered.getClientSettings().getSetting(ClientSeeder.MCP_RESOURCE_SETTING));
            assertNull(registered.getClientSettings().getSetting(ClientSeeder.MCP_BACKEND_RESOURCE_SETTING));
        }
    }

    @Test
    void defaultsClaudeCodeLoopbackRegistrationToHomelabScopeWhenScopeIsOmitted() {
        McpClientRegistrationController controller = controller(true);
        Map<String, Object> request = Map.of(
                "client_name", "Claude Code",
                "redirect_uris", List.of("http://localhost:49152/callback"));

        ResponseEntity<Map<String, Object>> response = controller.register(request);

        assertEquals(HttpStatus.CREATED, response.getStatusCode());
        assertEquals("homelab.read", response.getBody().get("scope"));
        ArgumentCaptor<RegisteredClient> captor = ArgumentCaptor.forClass(RegisteredClient.class);
        verify(clients).save(captor.capture());
        assertEquals(Set.of("homelab.read"), captor.getValue().getScopes());
    }

    @Test
    void rejectsUnsafeClaudeCodeLoopbackCallbackVariants() {
        McpClientRegistrationController controller = controller(true);
        List<String> invalidCallbacks = List.of(
                "https://localhost:49152/callback",
                "http://localhost/callback",
                "http://localhost:0/callback",
                "http://localhost:65536/callback",
                "http://localhost:49152/other",
                "http://localhost:49152/callback/",
                "http://localhost:49152/callback?next=https://attacker.example",
                "http://localhost:49152/callback#fragment",
                "http://user@localhost:49152/callback",
                "http://attacker.example:49152/callback",
                "http://localhost.evil.example:49152/callback",
                "http://127.0.0.2:49152/callback",
                "http://[::1]:49152/callback");

        for (String callback : invalidCallbacks) {
            Map<String, Object> request = Map.of(
                    "redirect_uris", List.of(callback),
                    "scope", "homelab.read");
            ResponseEntity<Map<String, Object>> response = controller.register(request);
            assertEquals(HttpStatus.BAD_REQUEST, response.getStatusCode(), callback);
        }
        verify(clients, never()).save(any());
    }

    @Test
    void rejectsMixingClaudeCodeLoopbackCallbackWithOtherApprovedCallbacks() {
        McpClientRegistrationController controller = controller(true);
        Map<String, Object> request = Map.of(
                "redirect_uris", List.of(
                        "http://localhost:49152/callback",
                        "https://claude.ai/api/mcp/auth_callback"),
                "scope", "homelab.read");

        ResponseEntity<Map<String, Object>> response = controller.register(request);

        assertEquals(HttpStatus.BAD_REQUEST, response.getStatusCode());
        verify(clients, never()).save(any());
    }

    @Test
    void allowsClaudeCodeRefreshTokensButKeepsPublicHomelabOnlyRestrictions() {
        McpClientRegistrationController controller = controller(true);
        Map<String, Object> refreshGrant = Map.of(
                "redirect_uris", List.of("http://localhost:49152/callback"),
                "grant_types", List.of("authorization_code", "refresh_token"),
                "scope", "homelab.read");

        ResponseEntity<Map<String, Object>> accepted = controller.register(refreshGrant);

        assertEquals(HttpStatus.CREATED, accepted.getStatusCode());
        ArgumentCaptor<RegisteredClient> captor = ArgumentCaptor.forClass(RegisteredClient.class);
        verify(clients).save(captor.capture());
        RegisteredClient registered = captor.getValue();
        assertEquals(Set.of(AuthorizationGrantType.AUTHORIZATION_CODE, AuthorizationGrantType.REFRESH_TOKEN),
                registered.getAuthorizationGrantTypes());
        assertEquals(Set.of("homelab.read"), registered.getScopes());
        assertEquals(ClientAuthenticationMethod.NONE,
                registered.getClientAuthenticationMethods().iterator().next());
        assertTrue(registered.getClientSettings().isRequireProofKey());
        assertEquals(Duration.ofDays(30), registered.getTokenSettings().getRefreshTokenTimeToLive());
        assertFalse(registered.getTokenSettings().isReuseRefreshTokens());
        assertEquals(HOMELAB_RESOURCE,
                registered.getClientSettings().getSetting(ClientSeeder.MCP_RESOURCE_SETTING));
        assertNull(registered.getClientSettings().getSetting(ClientSeeder.MCP_BACKEND_RESOURCE_SETTING));

        Map<String, Object> kanbanScope = Map.of(
                "redirect_uris", List.of("http://localhost:49152/callback"),
                "scope", "kanban.read");
        Map<String, Object> confidentialClient = Map.of(
                "redirect_uris", List.of("http://localhost:49152/callback"),
                "token_endpoint_auth_method", "client_secret_post",
                "scope", "homelab.read");
        Map<String, Object> unsupportedGrant = Map.of(
                "redirect_uris", List.of("http://localhost:49152/callback"),
                "grant_types", List.of("authorization_code", "client_credentials"),
                "scope", "homelab.read");

        assertEquals(HttpStatus.BAD_REQUEST, controller.register(kanbanScope).getStatusCode());
        assertEquals(HttpStatus.BAD_REQUEST, controller.register(confidentialClient).getStatusCode());
        assertEquals(HttpStatus.BAD_REQUEST, controller.register(unsupportedGrant).getStatusCode());
        verify(clients, times(1)).save(any());
    }

    @Test
    void rejectsUnapprovedRedirectUris() {
        McpClientRegistrationController controller = controller(true);
        Map<String, Object> request = Map.of(
                "redirect_uris", List.of("https://attacker.example/callback"));

        ResponseEntity<Map<String, Object>> response = controller.register(request);

        assertEquals(HttpStatus.BAD_REQUEST, response.getStatusCode());
        assertEquals("invalid_client_metadata", response.getBody().get("error"));
        verify(clients, never()).save(any());
    }

    @Test
    void rejectsClientSuppliedSecrets() {
        McpClientRegistrationController controller = controller(true);
        Map<String, Object> request = Map.of(
                "redirect_uris", List.of("https://grok.com/connectors-oauth-exchange-code/"),
                "client_secret", "must-not-be-accepted");

        ResponseEntity<Map<String, Object>> response = controller.register(request);

        assertEquals(HttpStatus.BAD_REQUEST, response.getStatusCode());
        verify(clients, never()).save(any());
    }

    @Test
    void rejectsScopesOutsideKanbanMcpPermissions() {
        McpClientRegistrationController controller = controller(true);
        Map<String, Object> request = Map.of(
                "redirect_uris", List.of("https://grok.com/connectors-oauth-exchange-code/"),
                "scope", "kanban.read admin");

        ResponseEntity<Map<String, Object>> response = controller.register(request);

        assertEquals(HttpStatus.BAD_REQUEST, response.getStatusCode());
        verify(clients, never()).save(any());
    }

    @Test
    void registrationIsDisabledUnlessExplicitlyEnabled() {
        McpClientRegistrationController controller = controller(false);

        ResponseEntity<Map<String, Object>> response = controller.register(Map.of());

        assertEquals(HttpStatus.NOT_FOUND, response.getStatusCode());
        verify(clients, never()).save(any());
    }

    @Test
    void classifiesKnownTokenEndpointAuthenticationMethodsWithoutExposingUnknownValues() {
        assertEquals("omitted", McpClientRegistrationController.authenticationMethodCategory(null));
        assertEquals("none", McpClientRegistrationController.authenticationMethodCategory("none"));
        assertEquals("client_secret_basic",
                McpClientRegistrationController.authenticationMethodCategory("client_secret_basic"));
        assertEquals("client_secret_post",
                McpClientRegistrationController.authenticationMethodCategory("client_secret_post"));
        assertEquals("other",
                McpClientRegistrationController.authenticationMethodCategory("arbitrary-client-value"));
        assertEquals("invalid_type", McpClientRegistrationController.authenticationMethodCategory(42));
    }

    @Test
    void classifiesDcrGrantTypesWithoutLoggingArbitrarySubmittedValues() {
        assertEquals(List.of("authorization_code", "refresh_token"),
                McpClientRegistrationController.grantTypeCategories(
                        List.of("authorization_code", "refresh_token")));
        assertEquals(List.of("client_credentials", "other"),
                McpClientRegistrationController.grantTypeCategories(
                        List.of("client_credentials", "attacker-controlled-value")));
        assertEquals(List.of("omitted"),
                McpClientRegistrationController.grantTypeCategories(null));
        assertEquals(List.of("invalid_type"),
                McpClientRegistrationController.grantTypeCategories("authorization_code"));
        assertEquals(List.of("invalid_item"),
                McpClientRegistrationController.grantTypeCategories(List.of(42)));
    }


    @Test
    void acceptsOnlyTheExactOperatorConfiguredJarvisCallback() {
        String callback = "https://jarvis.example.test/auth/callback";
        Map<String, Object> request = Map.of(
                "client_name", "Jarvis Command - Kanban",
                "redirect_uris", List.of(callback),
                "grant_types", List.of("authorization_code", "refresh_token"),
                "response_types", List.of("code"),
                "token_endpoint_auth_method", "none",
                "scope", "kanban.read kanban.write");

        ResponseEntity<Map<String, Object>> accepted = controller(true, callback).register(request);
        assertEquals(HttpStatus.CREATED, accepted.getStatusCode());

        Map<String, Object> wrongCallback = Map.of(
                "client_name", "Jarvis Command - Kanban",
                "redirect_uris", List.of(callback + "/other"),
                "grant_types", List.of("authorization_code", "refresh_token"),
                "response_types", List.of("code"),
                "token_endpoint_auth_method", "none",
                "scope", "kanban.read kanban.write");
        ResponseEntity<Map<String, Object>> rejected = controller(true, callback).register(wrongCallback);
        assertEquals(HttpStatus.BAD_REQUEST, rejected.getStatusCode());
    }

    @Test
    void acceptsExactOperatorConfiguredPrivateLanHttpCallback() {
        String callback = "http://192.168.0.22:87/auth/callback";
        assertEquals(Set.of(callback),
                McpClientRegistrationController.parseConfiguredAdditionalRedirectUris(callback));

        Map<String, Object> request = Map.of(
                "client_name", "Jarvis Command",
                "redirect_uris", List.of(callback),
                "grant_types", List.of("authorization_code", "refresh_token"),
                "response_types", List.of("code"),
                "token_endpoint_auth_method", "none",
                "scope", "kanban.read kanban.write");
        ResponseEntity<Map<String, Object>> response = controller(true, callback).register(request);
        assertEquals(HttpStatus.CREATED, response.getStatusCode());
        ArgumentCaptor<RegisteredClient> captor = ArgumentCaptor.forClass(RegisteredClient.class);
        verify(clients).save(captor.capture());
        assertEquals(Set.of(callback), captor.getValue().getRedirectUris());
    }

    @Test
    void identifiesOnlyRfc1918PrivateLanIpv4Hosts() {
        assertTrue(McpClientRegistrationController.isPrivateLanIpv4("10.0.0.5"));
        assertTrue(McpClientRegistrationController.isPrivateLanIpv4("172.16.0.5"));
        assertTrue(McpClientRegistrationController.isPrivateLanIpv4("172.31.255.254"));
        assertTrue(McpClientRegistrationController.isPrivateLanIpv4("192.168.0.22"));

        assertFalse(McpClientRegistrationController.isPrivateLanIpv4("172.15.0.5"));
        assertFalse(McpClientRegistrationController.isPrivateLanIpv4("172.32.0.5"));
        assertFalse(McpClientRegistrationController.isPrivateLanIpv4("192.167.0.5"));
        assertFalse(McpClientRegistrationController.isPrivateLanIpv4("100.64.0.5"));
        assertFalse(McpClientRegistrationController.isPrivateLanIpv4("203.0.113.10"));
        assertFalse(McpClientRegistrationController.isPrivateLanIpv4("192.168.0.256"));
        assertFalse(McpClientRegistrationController.isPrivateLanIpv4("example.test"));
        assertFalse(McpClientRegistrationController.isPrivateLanIpv4("2001:db8::1"));
        assertFalse(McpClientRegistrationController.isPrivateLanIpv4(null));
    }

    @Test
    void rejectsUnsafeOperatorConfiguredRedirectUris() {
        assertThrows(IllegalArgumentException.class,
                () -> McpClientRegistrationController.parseConfiguredAdditionalRedirectUris(
                        "http://203.0.113.10:3000/auth/callback"));
        assertThrows(IllegalArgumentException.class,
                () -> McpClientRegistrationController.parseConfiguredAdditionalRedirectUris(
                        "http://169.254.10.20:3000/auth/callback"));
        assertThrows(IllegalArgumentException.class,
                () -> McpClientRegistrationController.parseConfiguredAdditionalRedirectUris(
                        "https://*.example.test/auth/callback"));
        assertThrows(IllegalArgumentException.class,
                () -> McpClientRegistrationController.parseConfiguredAdditionalRedirectUris(
                        "https://jarvis.example.test/auth/callback?next=https://evil.test"));
        assertThrows(IllegalArgumentException.class,
                () -> McpClientRegistrationController.parseConfiguredAdditionalRedirectUris(
                        "https://jarvis.example.test/auth/callback#fragment"));
        assertThrows(IllegalArgumentException.class,
                () -> McpClientRegistrationController.parseConfiguredAdditionalRedirectUris(
                        "https://user@jarvis.example.test/auth/callback"));
        assertThrows(IllegalArgumentException.class,
                () -> McpClientRegistrationController.parseConfiguredAdditionalRedirectUris(
                        "http://192.168.0.22/auth/callback"));
        assertThrows(IllegalArgumentException.class,
                () -> McpClientRegistrationController.parseConfiguredAdditionalRedirectUris(
                        "http://192.168.0.22:0/auth/callback"));
        assertThrows(IllegalArgumentException.class,
                () -> McpClientRegistrationController.parseConfiguredAdditionalRedirectUris(
                        "http://192.168.0.22:65536/auth/callback"));
    }

    private McpClientRegistrationController controller(boolean enabled) {
        return controller(enabled, "");
    }

    private McpClientRegistrationController controller(boolean enabled, String additionalRedirectUris) {
        return new McpClientRegistrationController(
                clients, passwordEncoder, enabled, MCP_RESOURCE, BACKEND_RESOURCE, HOMELAB_RESOURCE,
                additionalRedirectUris);
    }
}
