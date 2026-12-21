
package com.securedev;

import java.io.IOException;
import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securedev.controller.SecurityFindingController;
import com.securedev.entity.SecurityFinding;
import com.securedev.exception.GlobalExceptionHandler;
import com.securedev.repository.SecurityFindingRepository;
import com.securedev.service.GitleaksReportParser;
import com.securedev.service.RiskPrioritizationService;
import com.securedev.service.ScannerExecutionService;
import com.securedev.service.TrivyReportParser;

@WebMvcTest(SecurityFindingController.class)
@Import(GlobalExceptionHandler.class)
class SecuredevBackendApplicationTests {

    @Autowired
    private MockMvc mockMvc;

    @MockitoBean
    private SecurityFindingRepository repository;

    @MockitoBean
    private GitleaksReportParser gitleaksReportParser;

    @MockitoBean
    private TrivyReportParser trivyReportParser;

    @MockitoBean
    private ObjectMapper objectMapper;

    @MockitoBean
    private RiskPrioritizationService riskPrioritizationService;

    @MockitoBean
    private ScannerExecutionService scannerExecutionService;

    @Test
    void createFindingReturnsCreatedFinding() throws Exception {
        SecurityFinding saved = new SecurityFinding();
        saved.setTitle("Hardcoded API key");
        saved.setDescription("Secret found in source code");
        saved.setSeverity("HIGH");
        saved.setSourceTool("Gitleaks");

        when(repository.save(any(SecurityFinding.class))).thenReturn(saved);

        mockMvc.perform(post("/api/findings")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                    {
                      "title": "Hardcoded API key",
                      "description": "Secret found in source code",
                      "severity": "HIGH",
                      "sourceTool": "Gitleaks"
                    }
                    """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.title").value("Hardcoded API key"))
                .andExpect(jsonPath("$.severity").value("HIGH"));
    }

    @Test
    void listFindingsReturnsFindings() throws Exception {
        SecurityFinding finding = new SecurityFinding();
        finding.setTitle("Vulnerable container");
        finding.setSeverity("CRITICAL");
        finding.setSourceTool("Trivy");

        when(repository.findAll()).thenReturn(List.of(finding));

        mockMvc.perform(get("/api/findings"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].title").value("Vulnerable container"))
                .andExpect(jsonPath("$[0].severity").value("CRITICAL"));
    }

    @Test
    void getMissingFindingReturnsNotFound() throws Exception {
        when(repository.findById(99999L)).thenReturn(Optional.empty());

        mockMvc.perform(get("/api/findings/99999"))
                .andExpect(status().isNotFound());
    }

    @Test
    void invalidFindingReturnsBadRequest() throws Exception {
        mockMvc.perform(post("/api/findings")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                    {
                      "title": "",
                      "severity": "URGENT",
                      "sourceTool": ""
                    }
                    """))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.title").exists())
                .andExpect(jsonPath("$.severity").exists())
                .andExpect(jsonPath("$.sourceTool").exists());
    }

    @Test
    void importTrivyReportSavesNewFindings() throws Exception {
        SecurityFinding finding = new SecurityFinding();
        finding.setTitle("Trivy: CVE-TEST-123 in test-package");
        finding.setDescription("Test vulnerability");
        finding.setSeverity("HIGH");
        finding.setSourceTool("Trivy");

        when(trivyReportParser.parseReportFromJson(any(String.class)))
                .thenReturn(List.of(finding));
        when(repository.existsBySourceToolAndTitleAndDescription(
                "Trivy", finding.getTitle(), finding.getDescription()))
                .thenReturn(false);
        when(repository.saveAll(anyList()))
                .thenReturn(List.of(finding));

        mockMvc.perform(post("/api/findings/import/trivy")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                    {
                      "ArtifactName": "test-image",
                      "Results": []
                    }
                    """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].title")
                        .value("Trivy: CVE-TEST-123 in test-package"));

        verify(repository).saveAll(anyList());
    }

    @Test
    void importTrivyReportSkipsDuplicateFindings() throws Exception {
        SecurityFinding finding = new SecurityFinding();
        finding.setTitle("Trivy: CVE-TEST-123 in test-package");
        finding.setDescription("Test vulnerability");
        finding.setSeverity("HIGH");
        finding.setSourceTool("Trivy");

        when(trivyReportParser.parseReportFromJson(any(String.class)))
                .thenReturn(List.of(finding));
        when(repository.existsBySourceToolAndTitleAndDescription(
                "Trivy", finding.getTitle(), finding.getDescription()))
                .thenReturn(true);

        mockMvc.perform(post("/api/findings/import/trivy")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                    {
                      "ArtifactName": "test-image",
                      "Results": []
                    }
                    """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$").isEmpty());

        verify(repository).saveAll(
                argThat((List<SecurityFinding> list) -> list.isEmpty()));
    }

    @Test
    void importTrivyReportRejectsMalformedJson() throws Exception {
        when(trivyReportParser.parseReportFromJson(any(String.class)))
                .thenThrow(new java.io.IOException("Invalid Trivy report JSON"));

        mockMvc.perform(post("/api/findings/import/trivy")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{ invalid json"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void importGitleaksReportSavesNewFindings() throws Exception {
        SecurityFinding finding = new SecurityFinding();
        finding.setTitle("Hardcoded API key");
        finding.setDescription("Secret found in test file");
        finding.setSeverity("HIGH");
        finding.setSourceTool("Gitleaks");

        when(gitleaksReportParser.parseReportFromJson(any(String.class)))
                .thenReturn(List.of(finding));
        when(repository.existsBySourceToolAndTitleAndDescription(
                "Gitleaks", finding.getTitle(), finding.getDescription()))
                .thenReturn(false);
        when(repository.saveAll(anyList()))
                .thenReturn(List.of(finding));

        mockMvc.perform(post("/api/findings/import/gitleaks")
                .contentType(MediaType.APPLICATION_JSON)
                .content("[]"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].title").value("Hardcoded API key"));

        verify(repository).saveAll(anyList());
    }

    @Test
    void importGitleaksReportSkipsDuplicateFindings() throws Exception {
        SecurityFinding finding = new SecurityFinding();
        finding.setTitle("Hardcoded API key");
        finding.setDescription("Secret found in test file");
        finding.setSeverity("HIGH");
        finding.setSourceTool("Gitleaks");

        when(gitleaksReportParser.parseReportFromJson(any(String.class)))
                .thenReturn(List.of(finding));
        when(repository.existsBySourceToolAndTitleAndDescription(
                "Gitleaks", finding.getTitle(), finding.getDescription()))
                .thenReturn(true);

        mockMvc.perform(post("/api/findings/import/gitleaks")
                .contentType(MediaType.APPLICATION_JSON)
                .content("[]"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$").isEmpty());

        verify(repository).saveAll(
                argThat((List<SecurityFinding> list) -> list.isEmpty()));
    }

    @Test
    void importGitleaksReportRejectsMalformedJson() throws Exception {
        when(gitleaksReportParser.parseReportFromJson(any(String.class)))
                .thenThrow(new java.io.IOException("Invalid Gitleaks report JSON"));

        mockMvc.perform(post("/api/findings/import/gitleaks")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{ invalid json"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void scanEndpointReturnsScannerSummary() throws Exception {
        when(scannerExecutionService.scanRepository())
                .thenReturn(new ScannerExecutionService.ScanResult(0, 18, 0, 18));

        mockMvc.perform(post("/api/findings/scan"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.gitleaksFindings").value(0))
                .andExpect(jsonPath("$.trivyFindings").value(18))
                .andExpect(jsonPath("$.insertedFindings").value(0))
                .andExpect(jsonPath("$.duplicateFindings").value(18));
    }
    @Test
void getExistingFindingReturnsFinding() throws Exception {
    SecurityFinding finding = new SecurityFinding();
    finding.setTitle("Hardcoded API key");
    finding.setSeverity("HIGH");
    finding.setSourceTool("Gitleaks");

    when(repository.findById(1L))
            .thenReturn(Optional.of(finding));

    mockMvc.perform(get("/api/findings/1"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.title").value("Hardcoded API key"));
}

@Test
void resolveFindingUpdatesStatus() throws Exception {
    SecurityFinding finding = new SecurityFinding();
    finding.setTitle("Hardcoded API key");
    finding.setSeverity("HIGH");
    finding.setSourceTool("Gitleaks");

    when(repository.findById(1L))
            .thenReturn(Optional.of(finding));
    when(repository.save(any(SecurityFinding.class)))
            .thenAnswer(invocation -> invocation.getArgument(0));

    mockMvc.perform(patch("/api/findings/1/status")
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"status": "RESOLVED"}
                """))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.status").value("RESOLVED"));
}

@Test
void invalidStatusReturnsBadRequest() throws Exception {
    mockMvc.perform(patch("/api/findings/1/status")
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"status": "INVALID"}
                """))
            .andExpect(status().isBadRequest());

    verify(repository, never()).save(any(SecurityFinding.class));
}

@Test
void reopeningFindingUpdatesStatus() throws Exception {
    SecurityFinding finding = new SecurityFinding();
    finding.setTitle("Vulnerable dependency");
    finding.setSeverity("CRITICAL");
    finding.setSourceTool("Trivy");
    finding.setStatus("RESOLVED");

    when(repository.findById(1L))
            .thenReturn(Optional.of(finding));
    when(repository.save(any(SecurityFinding.class)))
            .thenAnswer(invocation -> invocation.getArgument(0));

    mockMvc.perform(patch("/api/findings/1/status")
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"status": "OPEN"}
                """))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.status").value("OPEN"));
        }
        @Test
        void getPrioritizedFindingsReturnsRankedFindings() throws Exception {
        SecurityFinding finding = new SecurityFinding();
        finding.setTitle("Critical vulnerability");
        finding.setSeverity("CRITICAL");
        finding.setSourceTool("Trivy");

        when(riskPrioritizationService.getPrioritizedFindings())
                .thenReturn(List.of(finding));

        mockMvc.perform(get("/api/findings/prioritized"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].title")
                        .value("Critical vulnerability"))
                .andExpect(jsonPath("$[0].severity")
                        .value("CRITICAL"));
        }
        @Test
void scannerFailureReturnsInternalServerError() throws Exception {

    when(scannerExecutionService.scanRepository())
            .thenThrow(new IOException("Scanner failed"));

    mockMvc.perform(post("/api/findings/scan"))
            .andExpect(status().isInternalServerError());
}

@Test
void scannerInterruptionReturnsServiceUnavailable() throws Exception {

    when(scannerExecutionService.scanRepository())
            .thenThrow(new InterruptedException("Interrupted"));

    mockMvc.perform(post("/api/findings/scan"))
            .andExpect(status().isServiceUnavailable());
}


}
