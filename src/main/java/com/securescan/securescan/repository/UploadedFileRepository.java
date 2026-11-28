package com.securescan.securescan.repository;

import com.securescan.securescan.model.UploadedFile;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface UploadedFileRepository extends JpaRepository<UploadedFile, Long> {
    List<UploadedFile> findAllByOrderByUploadDateDesc();

    @Query("select u from UploadedFile u where u.scan.id = :scanId")
    Optional<UploadedFile> findByScanId(@Param("scanId") Long scanId);

    long countByDemoTrue();
}
