package com.securescan.securescan.boot;

import com.securescan.securescan.model.UploadedFile;
import com.securescan.securescan.repository.UploadedFileRepository;
import com.securescan.securescan.service.FileStorageService;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Component;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/** Packages the bundled sample project into a normal upload on first startup. */
@Component
public class DemoBootstrap {

    public static final List<String> DEMO_FILES = List.of(
            "src/main/java/com/example/demo/UserController.java",
            "src/main/java/com/example/demo/SessionManager.java",
            "src/main/resources/application.properties",
            "src/main/js/app.js",
            "src/main/py/legacy_auth.py",
            "src/main/php/legacy.php",
            "src/main/web/index.html",
            "schema.sql"
    );

    private final FileStorageService fileStorage;
    private final UploadedFileRepository uploadRepository;
    private volatile Long demoUploadId;

    public DemoBootstrap(FileStorageService fileStorage, UploadedFileRepository uploadRepository) {
        this.fileStorage = fileStorage;
        this.uploadRepository = uploadRepository;
    }

    @EventListener(ApplicationReadyEvent.class)
    public void initialize() {
        UploadedFile existing = uploadRepository.findAllByOrderByUploadDateDesc().stream()
                .filter(UploadedFile::isDemo)
                .findFirst()
                .orElse(null);
        if (existing != null) {
            demoUploadId = existing.getId();
            return;
        }
        try {
            UploadedFile created = fileStorage.storeDemoArchive(sampleArchive(),
                    "securescan-demo-project.zip", null);
            demoUploadId = created.getId();
        } catch (IOException ex) {
            throw new IllegalStateException("Could not prepare the bundled demo project", ex);
        }
    }

    public Long demoUploadId() {
        if (demoUploadId == null) {
            initialize();
        }
        if (demoUploadId == null) {
            throw new IllegalStateException("Demo project is not available");
        }
        return demoUploadId;
    }

    private byte[] sampleArchive() throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ZipOutputStream zip = new ZipOutputStream(bytes)) {
            for (String file : DEMO_FILES) {
                ClassPathResource resource = new ClassPathResource("demo-project/" + file);
                if (!resource.exists()) {
                    continue;
                }
                zip.putNextEntry(new ZipEntry(file));
                try (InputStream in = resource.getInputStream()) {
                    in.transferTo(zip);
                }
                zip.closeEntry();
            }
        }
        return bytes.toByteArray();
    }
}
