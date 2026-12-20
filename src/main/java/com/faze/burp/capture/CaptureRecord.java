package com.faze.burp.capture;

import java.time.Instant;

/**
 * One redacted request/response pair waiting for upload. Field names match the
 * {@code BurpUploadTraffic} record schema ({@code contracts/upload_batch.schema.json}).
 * {@code generation} is the session it was captured in; records from an earlier session are
 * never uploaded into a later one.
 */
public record CaptureRecord(
        String captureId,
        String source,
        String method,
        String url,
        int statusCode,
        byte[] request,
        byte[] response,
        boolean requestTruncated,
        boolean responseTruncated,
        Instant capturedAt,
        long assetId,
        String assetLabel,
        long generation) {

    /** Base64 inflates by 4/3; plus a fixed allowance for the JSON fields. */
    public long wireBytes() {
        return ((long) request.length + response.length) * 4 / 3 + 512 + url.length();
    }

    public long memoryBytes() {
        return (long) request.length + response.length + 256 + url.length() * 2L;
    }
}
