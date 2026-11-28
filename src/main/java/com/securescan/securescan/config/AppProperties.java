package com.securescan.securescan.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "securescan")
public class AppProperties {

    private Storage storage = new Storage();
    private Upload upload = new Upload();
    private Dast dast = new Dast();
    private Auth auth = new Auth();

    public Storage getStorage() {
        return storage;
    }

    public void setStorage(Storage storage) {
        this.storage = storage;
    }

    public Upload getUpload() {
        return upload;
    }

    public void setUpload(Upload upload) {
        this.upload = upload;
    }

    public Dast getDast() {
        return dast;
    }

    public void setDast(Dast dast) {
        this.dast = dast;
    }

    public Auth getAuth() {
        return auth;
    }

    public void setAuth(Auth auth) {
        this.auth = auth;
    }

    public static class Storage {
        private String uploadDir = "./storage/uploads";
        private String extractDir = "./storage/extracted";
        private String reportDir = "./storage/reports";

        public String getUploadDir() {
            return uploadDir;
        }

        public void setUploadDir(String uploadDir) {
            this.uploadDir = uploadDir;
        }

        public String getExtractDir() {
            return extractDir;
        }

        public void setExtractDir(String extractDir) {
            this.extractDir = extractDir;
        }

        public String getReportDir() {
            return reportDir;
        }

        public void setReportDir(String reportDir) {
            this.reportDir = reportDir;
        }
    }

    public static class Upload {
        private long maxFileBytes = 5 * 1024 * 1024L;
        private long maxArchiveBytes = 20 * 1024 * 1024L;
        private int maxArchiveEntries = 250;

        public long getMaxFileBytes() {
            return maxFileBytes;
        }

        public void setMaxFileBytes(long maxFileBytes) {
            this.maxFileBytes = maxFileBytes;
        }

        public long getMaxArchiveBytes() {
            return maxArchiveBytes;
        }

        public void setMaxArchiveBytes(long maxArchiveBytes) {
            this.maxArchiveBytes = maxArchiveBytes;
        }

        public int getMaxArchiveEntries() {
            return maxArchiveEntries;
        }

        public void setMaxArchiveEntries(int maxArchiveEntries) {
            this.maxArchiveEntries = maxArchiveEntries;
        }
    }

    public static class Dast {
        private int connectTimeoutMs = 3000;
        private int requestTimeoutMs = 8000;
        private int maxResponseBytes = 524288;
        private boolean allowLocalDemo = true;
        private boolean allowPrivateTargets = false;

        public int getConnectTimeoutMs() {
            return connectTimeoutMs;
        }

        public void setConnectTimeoutMs(int connectTimeoutMs) {
            this.connectTimeoutMs = connectTimeoutMs;
        }

        public int getRequestTimeoutMs() {
            return requestTimeoutMs;
        }

        public void setRequestTimeoutMs(int requestTimeoutMs) {
            this.requestTimeoutMs = requestTimeoutMs;
        }

        public int getMaxResponseBytes() {
            return maxResponseBytes;
        }

        public void setMaxResponseBytes(int maxResponseBytes) {
            this.maxResponseBytes = maxResponseBytes;
        }

        public boolean isAllowLocalDemo() {
            return allowLocalDemo;
        }

        public void setAllowLocalDemo(boolean allowLocalDemo) {
            this.allowLocalDemo = allowLocalDemo;
        }

        public boolean isAllowPrivateTargets() {
            return allowPrivateTargets;
        }

        public void setAllowPrivateTargets(boolean allowPrivateTargets) {
            this.allowPrivateTargets = allowPrivateTargets;
        }
    }

    public static class Auth {
        private String username = "admin";
        private String password = "SecureScan2026!";

        public String getUsername() {
            return username;
        }

        public void setUsername(String username) {
            this.username = username;
        }

        public String getPassword() {
            return password;
        }

        public void setPassword(String password) {
            this.password = password;
        }
    }
}
