package com.securescan.securescan.repository;

import com.securescan.securescan.model.Enums;
import com.securescan.securescan.model.Remediation;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface RemediationRepository extends JpaRepository<Remediation, Long> {
    @Query("select r from Remediation r where r.vulnerability.id = :vulnerabilityId")
    Optional<Remediation> findByVulnerabilityId(@Param("vulnerabilityId") Long vulnerabilityId);

    List<Remediation> findAllByOrderByCreatedAtDesc();

    long countByStatus(Enums.RemediationStatus status);
}
