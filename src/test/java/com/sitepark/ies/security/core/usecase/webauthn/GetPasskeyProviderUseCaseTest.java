package com.sitepark.ies.security.core.usecase.webauthn;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.sitepark.ies.security.core.domain.value.PasskeyProvider;
import com.sitepark.ies.security.core.port.PasskeyProviderDirectory;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class GetPasskeyProviderUseCaseTest {

  private static final String AAGUID = "ee882879-721c-4913-9775-3dfcce97072a";

  private PasskeyProviderDirectory directory;
  private GetPasskeyProviderUseCase useCase;

  @BeforeEach
  void setUp() {
    this.directory = mock();
    this.useCase = new GetPasskeyProviderUseCase(this.directory);
  }

  @Test
  void testFound() {
    PasskeyProvider provider =
        new PasskeyProvider(Map.of("en-US", "YubiKey 5"), null, null, null, null);
    when(this.directory.findByAaguid(UUID.fromString(AAGUID))).thenReturn(Optional.of(provider));
    assertEquals(
        Optional.of(provider),
        this.useCase.getPasskeyProvider(AAGUID),
        "the provider of the directory should be returned");
  }

  @Test
  void testUnknown() {
    when(this.directory.findByAaguid(UUID.fromString(AAGUID))).thenReturn(Optional.empty());
    assertEquals(
        Optional.empty(),
        this.useCase.getPasskeyProvider(AAGUID),
        "an unknown AAGUID should have no provider");
  }

  @Test
  void testNullAaguid() {
    assertEquals(
        Optional.empty(),
        this.useCase.getPasskeyProvider(null),
        "a missing AAGUID should have no provider");
  }

  @Test
  void testEmptyAaguid() {
    assertEquals(
        Optional.empty(),
        this.useCase.getPasskeyProvider(""),
        "an empty AAGUID should have no provider");
  }

  @Test
  void testBlankAaguid() {
    assertEquals(
        Optional.empty(),
        this.useCase.getPasskeyProvider(" "),
        "a blank AAGUID should have no provider");
  }

  @Test
  void testMalformedAaguid() {
    assertEquals(
        Optional.empty(),
        this.useCase.getPasskeyProvider("no-uuid"),
        "a malformed AAGUID should have no provider");
  }

  @Test
  void testZeroAaguid() {
    assertEquals(
        Optional.empty(),
        this.useCase.getPasskeyProvider("00000000-0000-0000-0000-000000000000"),
        "a zero AAGUID should have no provider");
  }

  @Test
  void testZeroAaguidIsNotLookedUp() {
    this.useCase.getPasskeyProvider("00000000-0000-0000-0000-000000000000");
    verifyNoInteractions(this.directory);
  }
}
