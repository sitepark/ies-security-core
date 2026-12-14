package com.sitepark.ies.security.core.usecase.emailcode;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.sitepark.ies.security.core.domain.service.AccessControl;
import com.sitepark.ies.security.core.domain.service.EmailCodeService;
import com.sitepark.ies.sharedkernel.security.AccessDeniedException;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class GetEmailCodeAddressUseCaseTest {

  private AccessControl accessControl;
  private EmailCodeService emailCodeService;
  private GetEmailCodeAddressUseCase useCase;

  @BeforeEach
  void setUp() {
    this.accessControl = mock();
    this.emailCodeService = mock();
    this.useCase = new GetEmailCodeAddressUseCase(this.accessControl, this.emailCodeService);
  }

  @Test
  void testSetUp() {
    when(this.accessControl.isEmailCodeManageable("7")).thenReturn(true);
    when(this.emailCodeService.address("7")).thenReturn(Optional.of("p@example.org"));
    assertEquals(
        Optional.of("p@example.org"),
        this.useCase.getEmailCodeAddress("7"),
        "the stored address is returned");
  }

  @Test
  void testNotSetUp() {
    when(this.accessControl.isEmailCodeManageable("7")).thenReturn(true);
    when(this.emailCodeService.address("7")).thenReturn(Optional.empty());
    assertEquals(
        Optional.empty(), this.useCase.getEmailCodeAddress("7"), "no address if not set up");
  }

  @Test
  @SuppressWarnings("PMD.UnitTestContainsTooManyAsserts")
  void testAccessDenied() {
    assertThrows(
        AccessDeniedException.class,
        () -> this.useCase.getEmailCodeAddress("7"),
        "reading the address must need access");
    verify(this.emailCodeService, never()).address("7");
  }
}
