package com.faze.burp.update;

import java.net.URI;

/** A published release. The addresses are null when it was published without a signed manifest. */
public record ReleaseOffer(ExtensionVersion version, URI jarUrl, URI manifestUrl) {
}
