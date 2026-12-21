package com.securedev;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import static org.mockito.Mockito.when;
import org.mockito.junit.jupiter.MockitoExtension;

import com.securedev.entity.SecurityFinding;
import com.securedev.repository.SecurityFindingRepository;
import com.securedev.service.RiskPrioritizationService;

@ExtendWith(MockitoExtension.class)
class RiskPrioritizationServiceTests {

    @Mock
    private SecurityFindingRepository repository;

    @InjectMocks
    private RiskPrioritizationService service;

    @Test
    void prioritizesFindingsBySeverity() {

        SecurityFinding low = createFinding("LOW", "Low issue");
        SecurityFinding critical = createFinding("CRITICAL", "Critical issue");
        SecurityFinding high = createFinding("HIGH", "High issue");
        SecurityFinding medium = createFinding("MEDIUM", "Medium issue");

        when(repository.findAllByOrderByDetectedAtDesc())
                .thenReturn(List.of(low, critical, high, medium));

        List<SecurityFinding> result =
                service.getPrioritizedFindings();

        assertEquals(4, result.size());
        assertEquals("CRITICAL", result.get(0).getSeverity());
        assertEquals("HIGH", result.get(1).getSeverity());
        assertEquals("MEDIUM", result.get(2).getSeverity());
        assertEquals("LOW", result.get(3).getSeverity());
    }

    private SecurityFinding createFinding(
            String severity, String title) {

        SecurityFinding finding = new SecurityFinding();
        finding.setSeverity(severity);
        finding.setTitle(title);
        finding.setSourceTool("Test");

        return finding;
    }
    @Test
    void excludesResolvedFindingsFromPrioritizedList() {

        SecurityFinding open = createFinding("CRITICAL", "Open issue");
        SecurityFinding resolved = createFinding("HIGH", "Resolved issue");

        resolved.setStatus("RESOLVED");

        when(repository.findAllByOrderByDetectedAtDesc())
                .thenReturn(List.of(resolved, open));

        List<SecurityFinding> result =
                service.getPrioritizedFindings();

        assertEquals(1, result.size());
        assertEquals("Open issue", result.get(0).getTitle());
        assertEquals("OPEN", result.get(0).getStatus());
    }
}