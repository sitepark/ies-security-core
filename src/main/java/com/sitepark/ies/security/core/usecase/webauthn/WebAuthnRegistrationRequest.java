package com.sitepark.ies.security.core.usecase.webauthn;

import org.jspecify.annotations.Nullable;

public record WebAuthnRegistrationRequest(
    String userId, String origin, String applicationName, @Nullable String keyName) {}
