package com.sitepark.ies.security.core.domain.exception;

import java.io.Serial;

/** Thrown when the name of a passkey is too long. */
public class InvalidPasskeyNameException extends WebAuthnInvalidRequestException {

  @Serial private static final long serialVersionUID = 1L;

  public InvalidPasskeyNameException(String msg) {
    super(msg);
  }
}
