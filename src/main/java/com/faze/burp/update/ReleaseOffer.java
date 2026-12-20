package com.faze.burp.update;

import java.net.URI;

/** A newer published release the user can download. */
public record ReleaseOffer(ExtensionVersion version, URI jarUrl, URI sha256Url, long jarBytes) {
}
