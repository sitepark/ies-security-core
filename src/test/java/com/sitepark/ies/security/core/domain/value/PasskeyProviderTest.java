package com.sitepark.ies.security.core.domain.value;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;

class PasskeyProviderTest {

  @Test
  void testNameIsEnglish() {
    PasskeyProvider provider =
        new PasskeyProvider(Map.of("de-DE", "Schlüssel", "en-US", "Key"), null, null, null, null);
    assertEquals("Key", provider.name(), "the English name should be the default");
  }

  @Test
  void testNameFallsBackToFirst() {
    PasskeyProvider provider =
        new PasskeyProvider(Map.of("de-DE", "Schlüssel"), null, null, null, null);
    assertEquals("Schlüssel", provider.name(), "the first name should be used without English");
  }

  @Test
  void testEmptyNames() {
    assertThrows(
        IllegalArgumentException.class,
        () -> new PasskeyProvider(Map.of(), null, null, null, null),
        "names must not be empty");
  }

  @Test
  void testNamesAreCopied() {
    var names = new HashMap<String, String>();
    names.put("en-US", "Key");
    PasskeyProvider provider = new PasskeyProvider(names, null, null, null, null);
    names.put("en-US", "Changed");
    assertEquals("Key", provider.name(), "later changes of the map should not leak in");
  }

  @Test
  void testLightImagePrefersIcon() {
    PasskeyProvider provider =
        new PasskeyProvider(Map.of("en-US", "Key"), "icon", "iconDark", "logo", "logoDark");
    assertEquals("icon", provider.lightImage(), "the icon should win over the logo");
  }

  @Test
  void testDarkImagePrefersIcon() {
    PasskeyProvider provider =
        new PasskeyProvider(Map.of("en-US", "Key"), "icon", "iconDark", "logo", "logoDark");
    assertEquals("iconDark", provider.darkImage(), "the dark icon should win over the dark logo");
  }

  @Test
  void testLightImageFallsBackToLogo() {
    PasskeyProvider provider =
        new PasskeyProvider(Map.of("en-US", "Key"), null, null, "logo", "logoDark");
    assertEquals("logo", provider.lightImage(), "the logo should be used without icon");
  }

  @Test
  void testDarkImageFallsBackToLogo() {
    PasskeyProvider provider =
        new PasskeyProvider(Map.of("en-US", "Key"), null, null, "logo", "logoDark");
    assertEquals("logoDark", provider.darkImage(), "the dark logo should be used without icon");
  }

  @Test
  void testNoLightImage() {
    PasskeyProvider provider = new PasskeyProvider(Map.of("en-US", "Key"), null, null, null, null);
    assertNull(provider.lightImage(), "there should be no light image");
  }

  @Test
  void testNoDarkImage() {
    PasskeyProvider provider = new PasskeyProvider(Map.of("en-US", "Key"), null, null, null, null);
    assertNull(provider.darkImage(), "there should be no dark image");
  }
}
