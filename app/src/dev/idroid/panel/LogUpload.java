// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.os.Build;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;

/**
 * Sends a log archive (LogShare.collect) to this fork's log receiver (tools/logserver), so a
 * problem can be debugged without the archive being passed by hand. The token only lets an
 * archive in (at most 24 MiB, kept 14 days); it reads nothing.
 */
final class LogUpload {
    private static final String URL = "https://idroid-logs.totop275.workers.dev/u";
    private static final String TOKEN = "@LOG_UPLOAD_TOKEN@";  // filled in by the CI build (secret LOG_UPLOAD_TOKEN); a local build is refused

    private LogUpload() {}

    /** Uploads the archive and returns its id on the receiver. Blocks: call it off the UI thread. */
    static String send(File zip) throws IOException {
        if (zip.length() > (24L << 20)) throw new IOException("the archive is larger than 24 MiB");
        HttpURLConnection c = (HttpURLConnection) new URL(URL).openConnection();
        try {
            c.setRequestMethod("POST");
            c.setConnectTimeout(15000);
            c.setReadTimeout(60000);
            c.setDoOutput(true);
            c.setFixedLengthStreamingMode(zip.length());
            c.setRequestProperty("X-Upload-Token", TOKEN);
            c.setRequestProperty("X-Device", Build.MANUFACTURER + " " + Build.MODEL);
            c.setRequestProperty("Content-Type", "application/zip");
            try (InputStream in = new FileInputStream(zip); OutputStream out = c.getOutputStream()) {
                byte[] buf = new byte[64 << 10];
                for (int n; (n = in.read(buf)) > 0; ) out.write(buf, 0, n);
            }
            int code = c.getResponseCode();
            if (code != 200) throw new IOException("HTTP " + code);
            try (InputStream in = c.getInputStream()) {
                java.io.ByteArrayOutputStream b = new java.io.ByteArrayOutputStream();
                byte[] buf = new byte[1024];
                for (int n; (n = in.read(buf)) > 0; ) b.write(buf, 0, n);
                String body = b.toString("UTF-8");
                int i = body.indexOf("\"id\":\""), j = i < 0 ? -1 : body.indexOf('"', i + 6);
                return j < 0 ? "?" : body.substring(i + 6, j);
            }
        } finally {
            c.disconnect();
        }
    }
}
