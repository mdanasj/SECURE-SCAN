package com.securescan.securescan.service;

import com.securescan.securescan.config.AppProperties;
import com.securescan.securescan.exception.ApiException;
import com.securescan.securescan.model.UploadedFile;
import com.securescan.securescan.repository.UploadedFileRepository;
import com.securescan.securescan.util.LanguageDetector;
import jakarta.annotation.PostConstruct;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/** Stores uploads outside the database and extracts ZIP archives with strict safety limits. */
@Service
public class FileStorageService {

    public record SourceFile(String relativeName, Path path, String language) {
    }

    private final AppProperties properties;
    private final UploadedFileRepository repository;
    private Path uploadRoot;
    private Path extractRoot;
    private Path reportRoot;

    public FileStorageService(AppProperties properties, UploadedFileRepository repository) {
        this.properties = properties;
        this.repository = repository;
    }

    @PostConstruct
    void init() throws IOException {
        uploadRoot = Paths.get(properties.getStorage().getUploadDir()).toAbsolutePath().normalize();
        extractRoot = Paths.get(properties.getStorage().getExtractDir()).toAbsolutePath().normalize();
        reportRoot = Paths.get(properties.getStorage().getReportDir()).toAbsolutePath().normalize();
        Files.createDirectories(uploadRoot);
        Files.createDirectories(extractRoot);
        Files.createDirectories(reportRoot);
    }

    public UploadedFile store(MultipartFile file, String languageHint) {
        if (file == null || file.isEmpty()) {
            throw ApiException.badRequest("No file was uploaded");
        }
        String originalName = validateFileName(file.getOriginalFilename());
        String extension = LanguageDetector.extension(originalName);
        boolean archive = "zip".equals(extension);
        long limit = archive ? properties.getUpload().getMaxArchiveBytes() : properties.getUpload().getMaxFileBytes();
        if (file.getSize() > limit) {
            throw new ApiException(HttpStatus.PAYLOAD_TOO_LARGE,
                    "File exceeds the " + limit + " byte limit for this upload type");
        }

        String storedName = UUID.randomUUID().toString().replace("-", "") + "." + extension;
        Path target = uploadRoot.resolve(storedName).normalize();
        try {
            byte[] bytes = file.getBytes();
            if (bytes.length > limit) {
                throw new ApiException(HttpStatus.PAYLOAD_TOO_LARGE, "Uploaded content exceeds the size limit");
            }
            Files.write(target, bytes, StandardOpenOption.CREATE_NEW);

            UploadedFile entity = new UploadedFile();
            entity.setOriginalName(originalName);
            entity.setStoredName(storedName);
            entity.setLanguage(languageHint != null && !languageHint.isBlank()
                    ? languageHint.toLowerCase(Locale.ROOT) : LanguageDetector.detect(originalName));
            entity.setSize(bytes.length);
            entity.setSha256(sha256(bytes));
            entity.setUploadDate(LocalDateTime.now());
            entity.setStoredPath(target.toString());

            if (archive) {
                int extracted = extractArchive(target, storedName);
                entity.setExtractedFileCount(extracted);
            }
            return repository.save(entity);
        } catch (IOException ex) {
            throw new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, "Could not store uploaded file: " + ex.getMessage());
        }
    }

    /** Stores demo source files as a normal upload record so the demo appears in scan history. */
    public UploadedFile storeDemoArchive(byte[] bytes, String originalName, String languageHint) {
        if (bytes.length > properties.getUpload().getMaxArchiveBytes()) {
            throw ApiException.badRequest("Demo archive exceeds size limit");
        }
        String extension = LanguageDetector.extension(originalName);
        String storedName = "demo-" + UUID.randomUUID().toString().substring(0, 12) + "." + extension;
        Path target = uploadRoot.resolve(storedName).normalize();
        try {
            Files.write(target, bytes, StandardOpenOption.CREATE_NEW);
            UploadedFile entity = new UploadedFile();
            entity.setOriginalName(originalName);
            entity.setStoredName(storedName);
            entity.setLanguage(languageHint);
            entity.setSize(bytes.length);
            entity.setSha256(sha256(bytes));
            entity.setStoredPath(target.toString());
            entity.setDemo(true);
            if ("zip".equals(extension)) {
                entity.setExtractedFileCount(extractArchive(target, storedName));
            }
            return repository.save(entity);
        } catch (IOException ex) {
            throw new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, "Could not store demo archive: " + ex.getMessage());
        }
    }

    public List<SourceFile> sourceFiles(UploadedFile upload) {
        List<SourceFile> result = new ArrayList<>();
        try {
            if ("zip".equals(LanguageDetector.extension(upload.getStoredName()))) {
                Path base = extractRoot.resolve(upload.getStoredName()).normalize();
                if (!Files.isDirectory(base)) {
                    return result;
                }
                try (var stream = Files.walk(base)) {
                    stream.filter(Files::isRegularFile)
                            .filter(p -> LanguageDetector.detect(p.getFileName().toString()) != null)
                            .sorted()
                            .forEach(p -> result.add(new SourceFile(
                                    base.relativize(p).toString().replace('\\', '/'), p,
                                    detectLanguage(upload, p))));
                }
            } else {
                Path path = Paths.get(upload.getStoredPath()).normalize();
                if (!path.startsWith(uploadRoot) || !Files.isRegularFile(path)) {
                    throw ApiException.badRequest("Stored upload is no longer available");
                }
                result.add(new SourceFile(upload.getOriginalName(), path,
                        detectLanguage(upload, path)));
            }
        } catch (IOException ex) {
            throw new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, "Could not read uploaded source: " + ex.getMessage());
        }
        return result;
    }

    private String detectLanguage(UploadedFile upload, Path file) {
        String detected = LanguageDetector.detect(file.getFileName().toString());
        if (detected != null) {
            return detected;
        }
        return upload.getLanguage() != null && LanguageDetector.SUPPORTED.contains(upload.getLanguage())
                ? upload.getLanguage() : "unknown";
    }

    private int extractArchive(Path archive, String storedName) throws IOException {
        Path destination = extractRoot.resolve(storedName).normalize();
        if (!destination.startsWith(extractRoot)) {
            throw ApiException.badRequest("Invalid extraction directory");
        }
        Files.createDirectories(destination);
        int count = 0;
        long totalBytes = 0;
        try (ZipInputStream zis = new ZipInputStream(Files.newInputStream(archive))) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                count++;
                if (count > properties.getUpload().getMaxArchiveEntries()) {
                    throw ApiException.badRequest("Archive contains too many entries (maximum "
                            + properties.getUpload().getMaxArchiveEntries() + ")");
                }
                String entryName = entry.getName().replace('\\', '/');
                Path resolved = destination.resolve(entryName).normalize();
                if (!resolved.startsWith(destination)) {
                    throw ApiException.badRequest("Archive contains an unsafe path: " + entryName);
                }
                if (entry.isDirectory() || LanguageDetector.detect(entryName) == null) {
                    continue;
                }
                if (entry.getSize() > properties.getUpload().getMaxFileBytes()) {
                    throw ApiException.badRequest("Archive entry exceeds file size limit: " + entryName);
                }
                Files.createDirectories(resolved.getParent());
                long written = 0;
                byte[] buffer = new byte[8192];
                int read;
                while ((read = zis.read(buffer)) != -1) {
                    written += read;
                    totalBytes += read;
                    if (written > properties.getUpload().getMaxFileBytes()
                            || totalBytes > properties.getUpload().getMaxArchiveBytes()) {
                        throw ApiException.badRequest("Archive content exceeds size limit: " + entryName);
                    }
                    Files.write(resolved, java.util.Arrays.copyOf(buffer, read), StandardOpenOption.CREATE,
                            StandardOpenOption.APPEND);
                }
            }
        }
        return count;
    }

    private String validateFileName(String name) {
        if (name == null || name.isBlank()) {
            throw ApiException.badRequest("Uploaded file has no name");
        }
        String clean = name.replace('\\', '/');
        int slash = clean.lastIndexOf('/');
        if (slash >= 0) {
            clean = clean.substring(slash + 1);
        }
        if (clean.isBlank() || clean.contains("..") || clean.indexOf('\0') >= 0
                || clean.equals(".") || clean.length() > 255) {
            throw ApiException.badRequest("Invalid file name");
        }
        String extension = LanguageDetector.extension(clean);
        if (!LanguageDetector.ALLOWED_EXTENSIONS.contains(extension)) {
            throw ApiException.badRequest("Unsupported file type '.'" + extension
                    + "'. Allowed: " + String.join(", ", LanguageDetector.ALLOWED_EXTENSIONS));
        }
        return clean;
    }

    public Path reportDirectory() {
        return reportRoot;
    }

    public UploadedFile findUpload(Long id) {
        return repository.findById(id).orElseThrow(() -> ApiException.notFound("Upload not found: " + id));
    }

    private static String sha256(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (NoSuchAlgorithmException ex) {
            return "";
        }
    }
}
