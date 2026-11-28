package com.securescan.securescan.util;

import com.securescan.securescan.config.AppProperties;
import com.securescan.securescan.exception.ApiException;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;

import java.net.*;
import java.util.Locale;

/**
 * Validates scan targets before any network request. Local/private targets are
 * rejected unless they are the bundled, explicitly allow-listed demo endpoint
 * (or an administrator enables private targets for a controlled lab).
 */
@Component
public class TargetValidator {

    public record Validation(String normalizedUrl, URI uri, boolean demoTarget, String note) {
    }

    private final AppProperties properties;

    public TargetValidator(AppProperties properties) {
        this.properties = properties;
    }

    public Validation validate(String rawTarget) {
        if (rawTarget == null || rawTarget.isBlank()) {
            throw ApiException.badRequest("Target URL is required");
        }
        String target = rawTarget.trim();
        if (!target.matches("(?i)^https?://.*")) {
            target = "http://" + target;
        }
        URI uri;
        try {
            uri = new URI(target);
        } catch (URISyntaxException ex) {
            throw ApiException.badRequest("Invalid URL syntax: " + ex.getMessage());
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (!scheme.equals("http") && !scheme.equals("https")) {
            throw ApiException.badRequest("Only http and https targets are supported");
        }
        if (uri.getUserInfo() != null || uri.getHost() == null || uri.getHost().isBlank()) {
            throw ApiException.badRequest("Target URL must contain a valid host and no embedded credentials");
        }
        if (uri.getRawPath() != null && uri.getRawPath().length() > 512) {
            throw ApiException.badRequest("Target URL path is too long");
        }

        String host = uri.getHost().toLowerCase(Locale.ROOT);
        int port = uri.getPort() < 0 ? (scheme.equals("https") ? 443 : 80) : uri.getPort();
        if (port < 1 || port > 65535) {
            throw ApiException.badRequest("Invalid target port");
        }

        boolean restricted = isRestrictedHost(host);
        boolean demoPath = uri.getPath() != null && uri.getPath().startsWith("/demo-target");
        if (restricted) {
            if (properties.getDast().isAllowPrivateTargets()) {
                return new Validation(uri.toString(), uri, demoPath,
                        "Private target scanning is explicitly enabled by configuration.");
            }
            if (properties.getDast().isAllowLocalDemo() && isLoopbackHost(host) && demoPath) {
                return new Validation(uri.toString(), uri, true,
                        "Authorized local demonstration target only.");
            }
            throw new ApiException(HttpStatus.FORBIDDEN,
                    "Scanning private, loopback or link-local addresses is blocked. "
                            + "Use the bundled /demo-target endpoint or explicitly enable a controlled lab.");
        }
        return new Validation(uri.toString(), uri, false, "Public target; authorized scanning only.");
    }

    public Validation validateRedirect(URI current, String location) {
        try {
            URI resolved = current.resolve(location);
            return validate(resolved.toString());
        } catch (IllegalArgumentException ex) {
            throw ApiException.badRequest("Invalid redirect target");
        }
    }

    private boolean isRestrictedHost(String host) {
        if (isLoopbackHost(host) || host.endsWith(".localhost") || host.endsWith(".local")
                || host.endsWith(".internal") || host.equals("0.0.0.0")) {
            return true;
        }
        try {
            InetAddress[] addresses = InetAddress.getAllByName(host);
            for (InetAddress address : addresses) {
                if (isRestrictedAddress(address)) {
                    return true;
                }
            }
        } catch (UnknownHostException ex) {
            throw ApiException.badRequest("Target host could not be resolved: " + host);
        }
        return false;
    }

    private boolean isLoopbackHost(String host) {
        return host.equals("localhost") || host.equals("127.0.0.1") || host.equals("::1")
                || host.startsWith("127.") || host.endsWith(".localhost");
    }

    private boolean isRestrictedAddress(InetAddress address) {
        if (address.isLoopbackAddress() || address.isLinkLocalAddress() || address.isSiteLocalAddress()
                || address.isAnyLocalAddress() || address.isMulticastAddress()) {
            return true;
        }
        byte[] bytes = address.getAddress();
        if (bytes.length == 16) {
            // IPv6 unique local fc00::/7
            return (bytes[0] & 0xFE) == 0xFC;
        }
        return false;
    }
}
