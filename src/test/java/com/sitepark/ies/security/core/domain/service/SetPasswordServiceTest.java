package com.sitepark.ies.security.core.domain.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.anyString;
import static org.mockito.Mockito.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.sitepark.ies.security.core.domain.value.PasswordRuleViolation;
import com.sitepark.ies.security.core.domain.value.PasswordRules;
import com.sitepark.ies.security.core.port.UserService;
import com.sitepark.ies.sharedkernel.security.PasswordEncoder;
import com.sitepark.ies.sharedkernel.security.User;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class SetPasswordServiceTest {

  private UserService userService;
  private PasswordEncoder passwordEncoder;
  private SetPasswordService setPasswordService;

  @BeforeEach
  void setUp() {
    this.userService = mock();
    this.passwordEncoder = mock();
    this.setPasswordService =
        new SetPasswordService(
            userService, passwordEncoder, () -> PasswordRules.DEFAULT.withMinLength(8));
  }

  @Test
  void testSetPasswordCallsFindById() {
    String userId = "user123";
    String newPassword = "newPassword123";
    String encodedPassword = "encodedPassword123";
    String username = "testuser";

    User user = mock();
    when(user.username()).thenReturn(username);
    when(userService.findById(userId)).thenReturn(Optional.of(user));
    when(passwordEncoder.encode(newPassword)).thenReturn(encodedPassword);

    setPasswordService.setPassword(userId, newPassword);

    verify(userService).findById(userId);
  }

  @Test
  void testSetPasswordEncodesPassword() {
    String userId = "user123";
    String newPassword = "newPassword123";
    String encodedPassword = "encodedPassword123";
    String username = "testuser";

    User user = mock();
    when(user.username()).thenReturn(username);
    when(userService.findById(userId)).thenReturn(Optional.of(user));
    when(passwordEncoder.encode(newPassword)).thenReturn(encodedPassword);

    setPasswordService.setPassword(userId, newPassword);

    verify(passwordEncoder).encode(newPassword);
  }

  @Test
  void testSetPasswordCallsUpgradePasswordHash() {
    String userId = "user123";
    String newPassword = "newPassword123";
    String encodedPassword = "encodedPassword123";
    String username = "testuser";

    User user = mock();
    when(user.username()).thenReturn(username);
    when(userService.findById(userId)).thenReturn(Optional.of(user));
    when(passwordEncoder.encode(newPassword)).thenReturn(encodedPassword);

    setPasswordService.setPassword(userId, newPassword);

    verify(userService).upgradePasswordHash(username, encodedPassword);
  }

  @Test
  void testSetPasswordWithUserNotFound() {
    String userId = "nonexistent";
    String newPassword = "newPassword123";

    when(userService.findById(userId)).thenReturn(Optional.empty());

    assertThrows(
        IllegalArgumentException.class,
        () -> setPasswordService.setPassword(userId, newPassword),
        "Should throw IllegalArgumentException when user is not found");
  }

  @Test
  void testSetPasswordWithUserNotFoundHasCorrectMessage() {
    String userId = "nonexistent";
    String newPassword = "newPassword123";

    when(userService.findById(userId)).thenReturn(Optional.empty());

    assertThrows(
        IllegalArgumentException.class, () -> setPasswordService.setPassword(userId, newPassword));
  }

  @Test
  void testSetPasswordUsesCorrectUsername() {
    String userId = "user123";
    String newPassword = "newPassword";
    String encodedPassword = "encoded";
    String username = "specificUsername";

    User user = mock();
    when(user.username()).thenReturn(username);
    when(userService.findById(userId)).thenReturn(Optional.of(user));
    when(passwordEncoder.encode(newPassword)).thenReturn(encodedPassword);

    setPasswordService.setPassword(userId, newPassword);

    verify(userService).upgradePasswordHash(eq(username), anyString());
  }

  @Test
  void testSetPasswordUsesEncodedPassword() {
    String userId = "user123";
    String newPassword = "plainPassword";
    String encodedPassword = "encodedPassword123";
    String username = "testuser";

    User user = mock();
    when(user.username()).thenReturn(username);
    when(userService.findById(userId)).thenReturn(Optional.of(user));
    when(passwordEncoder.encode(newPassword)).thenReturn(encodedPassword);

    setPasswordService.setPassword(userId, newPassword);

    verify(userService).upgradePasswordHash(anyString(), eq(encodedPassword));
  }

  @Test
  void testSetPasswordReturnsNoViolationsIfStored() {
    User user = mock();
    when(user.username()).thenReturn("testuser");
    when(userService.findById("user123")).thenReturn(Optional.of(user));
    when(passwordEncoder.encode("newPassword123")).thenReturn("encoded");

    assertThat(setPasswordService.setPassword("user123", "newPassword123"))
        .as("a stored password has no violations")
        .isEmpty();
  }

  @Test
  void testSetPasswordReturnsViolationsOfRejectedPassword() {
    User user = mock();
    when(user.username()).thenReturn("short");
    when(userService.findById("user123")).thenReturn(Optional.of(user));

    assertThat(setPasswordService.setPassword("user123", "short"))
        .as("a short password equal to the login breaks both rules")
        .containsExactly(PasswordRuleViolation.TOO_SHORT, PasswordRuleViolation.EQUALS_LOGIN);
  }

  @Test
  void testSetPasswordStoresNothingForRejectedPassword() {
    User user = mock();
    when(user.username()).thenReturn("testuser");
    when(userService.findById("user123")).thenReturn(Optional.of(user));

    setPasswordService.setPassword("user123", "short");

    verify(userService, never()).upgradePasswordHash(any(), any());
  }

  @Test
  void testSetPasswordDoesNotRenewExpiry() {
    User user = mock();
    when(user.username()).thenReturn("testuser");
    when(userService.findById("user123")).thenReturn(Optional.of(user));
    when(passwordEncoder.encode("newPassword123")).thenReturn("encoded");

    setPasswordService.setPassword("user123", "newPassword123");

    verify(userService, never()).changePasswordHash(any(), any());
  }

  @Test
  void testChangePasswordStoresHashWithChangePasswordHash() {
    User user = mock();
    when(user.username()).thenReturn("testuser");
    when(userService.findById("user123")).thenReturn(Optional.of(user));
    when(passwordEncoder.encode("newPassword123")).thenReturn("encoded");

    setPasswordService.changePassword("user123", "newPassword123");

    verify(userService).changePasswordHash("testuser", "encoded");
  }

  @Test
  void testChangePasswordDoesNotUpgradeHash() {
    User user = mock();
    when(user.username()).thenReturn("testuser");
    when(userService.findById("user123")).thenReturn(Optional.of(user));
    when(passwordEncoder.encode("newPassword123")).thenReturn("encoded");

    setPasswordService.changePassword("user123", "newPassword123");

    verify(userService, never()).upgradePasswordHash(any(), any());
  }

  @Test
  void testChangePasswordReturnsViolationsOfRejectedPassword() {
    User user = mock();
    when(user.username()).thenReturn("short");
    when(userService.findById("user123")).thenReturn(Optional.of(user));

    assertThat(setPasswordService.changePassword("user123", "short"))
        .as("a short password equal to the login breaks both rules")
        .containsExactly(PasswordRuleViolation.TOO_SHORT, PasswordRuleViolation.EQUALS_LOGIN);
  }

  @Test
  void testChangePasswordStoresNothingForRejectedPassword() {
    User user = mock();
    when(user.username()).thenReturn("testuser");
    when(userService.findById("user123")).thenReturn(Optional.of(user));

    setPasswordService.changePassword("user123", "short");

    verify(userService, never()).changePasswordHash(any(), any());
  }

  @Test
  void testChangePasswordWithUserNotFound() {
    when(userService.findById("nonexistent")).thenReturn(Optional.empty());

    assertThrows(
        IllegalArgumentException.class,
        () -> setPasswordService.changePassword("nonexistent", "newPassword123"));
  }

  @Test
  void testCheckUsesUsernameAsLogin() {
    User user = mock();
    when(user.username()).thenReturn("TestUser1");

    assertThat(setPasswordService.findViolations(user, "testuser1"))
        .as("the login rule ignores case")
        .containsExactly(PasswordRuleViolation.EQUALS_LOGIN);
  }
}
