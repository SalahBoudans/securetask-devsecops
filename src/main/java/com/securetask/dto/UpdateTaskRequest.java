package com.securetask.dto;

import com.securetask.entity.TaskStatus;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

public record UpdateTaskRequest(
        @NotBlank(message = "Le titre est obligatoire.")
        @Size(max = 100, message = "Le titre ne doit pas dépasser 100 caractères.") String title,
        @Size(max = 500, message = "La description ne doit pas dépasser 500 caractères.") String description,
        @NotNull(message = "Le statut est obligatoire.") TaskStatus status) {
}
