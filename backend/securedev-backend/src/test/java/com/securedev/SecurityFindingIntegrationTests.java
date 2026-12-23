
package com.securedev;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import com.securedev.entity.SecurityFinding;
import com.securedev.repository.SecurityFindingRepository;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("integration")
@Testcontainers
class SecurityFindingIntegrationTests {

   @Container
    static PostgreSQLContainer<?> postgres =
        new PostgreSQLContainer<>("postgres:17");

    @DynamicPropertySource
    static void databaseProperties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", postgres::getJdbcUrl);
        registry.add("spring.datasource.username", postgres::getUsername);
        registry.add("spring.datasource.password", postgres::getPassword);
    }

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private SecurityFindingRepository repository;



    @BeforeEach
    void cleanDatabase() {
        repository.deleteAll();
    }

    @Test
    void createFindingPersistsInDatabase() throws Exception {

        String request = """
                {
                    "title": "Integration test vulnerability",
                    "description": "Testing PostgreSQL persistence",
                    "severity": "HIGH",
                    "sourceTool": "Trivy"
                }
                """;
        mockMvc.perform(post("/api/findings")
                        .contentType("application/json")
                        .content(request))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.title")
                        .value("Integration test vulnerability"));
                

        SecurityFinding saved = repository.findAll().get(0);

        assertNotNull(saved.getId());

        SecurityFinding databaseFinding =
                repository.findById(saved.getId()).orElseThrow();

        assertEquals("HIGH", databaseFinding.getSeverity());
        assertEquals("OPEN", databaseFinding.getStatus());
    }

    @Test
    void statusUpdatePersistsInDatabase() throws Exception {

        SecurityFinding finding = createFinding(
                "Hardcoded secret", "HIGH", "Gitleaks");

        SecurityFinding saved = repository.saveAndFlush(finding);

        mockMvc.perform(patch(
                        "/api/findings/" + saved.getId() + "/status")
                        .contentType("application/json")
                        .content("""
                                {"status": "RESOLVED"}
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("RESOLVED"));

        SecurityFinding updated =
                repository.findById(saved.getId()).orElseThrow();

        assertEquals("RESOLVED", updated.getStatus());
    }

    @Test
    void prioritizedEndpointReturnsOnlyOpenFindingsInSeverityOrder()
            throws Exception {

        repository.save(createFinding("Low issue", "LOW", "Trivy"));
        repository.save(createFinding("Critical issue", "CRITICAL", "Trivy"));

        SecurityFinding resolved =
                createFinding("Resolved issue", "HIGH", "Gitleaks");
        resolved.setStatus("RESOLVED");
        repository.save(resolved);

        repository.flush();

        mockMvc.perform(get("/api/findings/prioritized"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(2))
                .andExpect(jsonPath("$[0].severity").value("CRITICAL"))
                .andExpect(jsonPath("$[1].severity").value("LOW"));
    }

    private SecurityFinding createFinding(
            String title, String severity, String sourceTool) {

        SecurityFinding finding = new SecurityFinding();
        finding.setTitle(title);
        finding.setDescription("Integration test finding");
        finding.setSeverity(severity);
        finding.setSourceTool(sourceTool);

        return finding;
    }
}
