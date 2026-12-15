package com.sitepark.ies.security.core.port;

import com.sitepark.ies.security.core.domain.value.SecurityChange;

/**
 * Tells a user that their login credentials or security settings changed, e.g. by e-mail.
 *
 * <p>The change is already made when this is called. An implementation sends nothing for a user
 * without an address or when notifications are switched off, and does not fail the caller for that.
 */
@FunctionalInterface
public interface SecurityChangeNotifier {

  void notify(SecurityChange change);
}
