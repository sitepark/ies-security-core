package com.sitepark.ies.security.core.domain.value;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * The credential manager or security key that created a passkey, e.g. a password manager or a
 * YubiKey, as the FIDO Convenience Metadata Service describes it. Meant to be shown to users, not
 * for security decisions.
 *
 * @param names the names to show by language tag, e.g. {@code en-US}; never empty
 * @param icon the icon of the authenticator for light backgrounds as {@code data:} URL; {@code
 *     null} if there is none
 * @param iconDark the icon of the authenticator for dark backgrounds as {@code data:} URL; {@code
 *     null} if there is none
 * @param providerLogoLight the logo of the provider for light backgrounds as {@code data:} URL;
 *     {@code null} if there is none
 * @param providerLogoDark the logo of the provider for dark backgrounds as {@code data:} URL;
 *     {@code null} if there is none
 */
public record PasskeyProvider(
    Map<String, String> names,
    @Nullable String icon,
    @Nullable String iconDark,
    @Nullable String providerLogoLight,
    @Nullable String providerLogoDark) {

  /** The language tag of the name every entry of the metadata service has. */
  public static final String DEFAULT_LANGUAGE = "en-US";

  public PasskeyProvider {
    Objects.requireNonNull(names, "names");
    if (names.isEmpty()) {
      throw new IllegalArgumentException("names must not be empty");
    }
    names = Collections.unmodifiableMap(new LinkedHashMap<>(names));
  }

  /** The English name, or the first name if there is no English one. */
  public String name() {
    String name = this.names.get(DEFAULT_LANGUAGE);
    if (name != null) {
      return name;
    }
    return this.names.values().iterator().next();
  }

  /**
   * The image to show on light backgrounds: the icon of the authenticator, otherwise the logo of
   * the provider, as credential managers often have only a logo.
   */
  public @Nullable String lightImage() {
    return this.icon != null ? this.icon : this.providerLogoLight;
  }

  /** The image to show on dark backgrounds: the dark icon, otherwise the dark provider logo. */
  public @Nullable String darkImage() {
    return this.iconDark != null ? this.iconDark : this.providerLogoDark;
  }
}
