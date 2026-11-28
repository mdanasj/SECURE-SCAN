package com.securescan.securescan.repository;

import com.securescan.securescan.model.Enums;
import com.securescan.securescan.model.Scan;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface ScanRepository extends JpaRepository<Scan, Long> {
    List<Scan> findAllByOrderByStartedAtDesc();

    List<Scan> findByTypeOrderByStartedAtDesc(Enums.ScanType type);

    long countByDemoTrue();
}
