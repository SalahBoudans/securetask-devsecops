package com.securetask.controller;

import com.jayway.jsonpath.JsonPath;
import com.securetask.entity.Task;
import com.securetask.entity.TaskStatus;
import com.securetask.repository.TaskRepository;
import java.time.Instant;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.hasSize;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
class TaskControllerTests {

    @Autowired
    private MockMvc mvc;

    @Autowired
    private TaskRepository repository;

    @BeforeEach
    void clearTasks() {
        repository.deleteAll();
    }

    @Test
    void createsTaskWithServerManagedFields() throws Exception {
        String response = mvc.perform(post("/api/tasks").contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"title":"Configurer Semgrep","description":"Intégrer SAST"}
                                """))
                .andExpect(status().isCreated())
                .andExpect(header().string("Location", org.hamcrest.Matchers.matchesPattern("/api/tasks/[0-9]+")))
                .andExpect(jsonPath("$.title").value("Configurer Semgrep"))
                .andExpect(jsonPath("$.description").value("Intégrer SAST"))
                .andExpect(jsonPath("$.status").value("TODO"))
                .andExpect(jsonPath("$.id").isNumber())
                .andExpect(jsonPath("$.createdAt").isString())
                .andExpect(jsonPath("$.updatedAt").isString())
                .andReturn().getResponse().getContentAsString();
        Task saved = repository.findAll().getFirst();
        assertThat(saved.getStatus()).isEqualTo(TaskStatus.TODO);
        assertThat(Instant.parse(JsonPath.read(response, "$.createdAt"))).isEqualTo(saved.getCreatedAt());
        assertThat(saved.getUpdatedAt()).isEqualTo(saved.getCreatedAt());
    }

    @ParameterizedTest
    @ValueSource(strings = {"{}", "{\"title\":null}", "{\"title\":\"\"}", "{\"title\":\"   \"}"})
    void rejectsMissingOrBlankTitle(String body) throws Exception {
        mvc.perform(post("/api/tasks").contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors.title").exists());
        assertThat(repository.count()).isZero();
    }

    @Test
    void rejectsOversizedFieldsOnCreateAndUpdate() throws Exception {
        Task task = repository.saveAndFlush(new Task("Original", null));
        for (String body : new String[]{
                "{\"title\":\"" + "a".repeat(101) + "\",\"status\":\"TODO\"}",
                "{\"title\":\"Valide\",\"description\":\"" + "a".repeat(501) + "\",\"status\":\"TODO\"}"}) {
            mvc.perform(post("/api/tasks").contentType(MediaType.APPLICATION_JSON).content(body))
                    .andExpect(status().isBadRequest());
            mvc.perform(put("/api/tasks/{id}", task.getId()).contentType(MediaType.APPLICATION_JSON).content(body))
                    .andExpect(status().isBadRequest());
        }
        assertThat(repository.findById(task.getId()).orElseThrow().getTitle()).isEqualTo("Original");
    }

    @Test
    void acceptsMaximumFieldLengths() throws Exception {
        mvc.perform(post("/api/tasks").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"title\":\"" + "a".repeat(100) + "\",\"description\":\"" + "b".repeat(500) + "\"}"))
                .andExpect(status().isCreated());
    }

    @Test
    void findsExistingTask() throws Exception {
        Task task = repository.saveAndFlush(new Task("Lire", null));
        mvc.perform(get("/api/tasks/{id}", task.getId()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(task.getId()))
                .andExpect(jsonPath("$.title").value("Lire"));
    }

    @Test
    void missingTasksReturn404ForReadUpdateAndDelete() throws Exception {
        mvc.perform(get("/api/tasks/9223372036854775807"))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.detail").value("Tâche introuvable."))
                .andExpect(jsonPath("$.trace").doesNotExist())
                .andExpect(jsonPath("$.exception").doesNotExist());
        mvc.perform(put("/api/tasks/9223372036854775807").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"title\":\"Valide\",\"status\":\"DONE\"}"))
                .andExpect(status().isNotFound());
        mvc.perform(delete("/api/tasks/9223372036854775807")).andExpect(status().isNotFound());
    }

    @Test
    void deletesTaskAndConfirmsAbsence() throws Exception {
        Task task = repository.saveAndFlush(new Task("Supprimer", null));
        mvc.perform(delete("/api/tasks/{id}", task.getId()))
                .andExpect(status().isNoContent()).andExpect(content().string(""));
        assertThat(repository.existsById(task.getId())).isFalse();
        mvc.perform(get("/api/tasks/{id}", task.getId())).andExpect(status().isNotFound());
    }

    @Test
    void listsEmptyThenPersistedTasksInIdOrder() throws Exception {
        mvc.perform(get("/api/tasks")).andExpect(status().isOk()).andExpect(content().json("[]"));
        repository.saveAndFlush(new Task("Première", null));
        repository.saveAndFlush(new Task("Deuxième", "Description"));
        mvc.perform(get("/api/tasks")).andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(2)))
                .andExpect(jsonPath("$[0].title").value("Première"))
                .andExpect(jsonPath("$[1].title").value("Deuxième"));
    }

    @Test
    void updatesTaskAndPreservesCreationTimestamp() throws Exception {
        Task task = repository.saveAndFlush(new Task("Original", "À effacer"));
        String response = mvc.perform(put("/api/tasks/{id}", task.getId()).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"title\":\"Modifiée\",\"status\":\"IN_PROGRESS\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.title").value("Modifiée"))
                .andExpect(jsonPath("$.status").value("IN_PROGRESS"))
                .andExpect(jsonPath("$.description").isEmpty())
                .andReturn().getResponse().getContentAsString();
        Task saved = repository.findById(task.getId()).orElseThrow();
        assertThat(saved.getCreatedAt()).isEqualTo(task.getCreatedAt());
        assertThat(saved.getUpdatedAt()).isAfter(task.getUpdatedAt());
        assertThat(Instant.parse(JsonPath.read(response, "$.updatedAt"))).isEqualTo(saved.getUpdatedAt());
        assertThat(saved.getTitle()).isEqualTo("Modifiée");
        assertThat(saved.getStatus()).isEqualTo(TaskStatus.IN_PROGRESS);
        assertThat(saved.getDescription()).isNull();
    }

    @ParameterizedTest
    @ValueSource(strings = {"{}", "{\"title\":\"\",\"status\":\"TODO\"}", "{\"title\":\"Valide\"}",
            "{\"title\":\"Valide\",\"status\":null}", "{\"title\":\"Valide\",\"status\":\"INVALID\"}"})
    void rejectsInvalidUpdateWithoutChangingTask(String body) throws Exception {
        Task task = repository.saveAndFlush(new Task("Original", null));
        mvc.perform(put("/api/tasks/{id}", task.getId()).contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isBadRequest());
        assertThat(repository.findById(task.getId()).orElseThrow().getTitle()).isEqualTo("Original");
    }

    @Test
    void rejectsMalformedJsonAndInvalidIdWithoutTechnicalDetails() throws Exception {
        String body = mvc.perform(post("/api/tasks").contentType(MediaType.APPLICATION_JSON).content("{broken"))
                .andExpect(status().isBadRequest()).andReturn().getResponse().getContentAsString();
        assertThat(body).doesNotContain("Exception", "trace", "Jackson", "broken");
        mvc.perform(get("/api/tasks/invalid")).andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.detail").value("La requête ne peut pas être traitée."));
    }

    @Test
    void h2ConsoleIsUnavailable() throws Exception {
        mvc.perform(get("/h2-console/")).andExpect(status().isNotFound());
    }
}
