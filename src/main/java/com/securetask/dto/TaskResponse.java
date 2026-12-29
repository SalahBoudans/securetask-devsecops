package com.securetask.dto;

import com.securetask.entity.TaskStatus;
import java.time.Instant;

public record TaskResponse(Long id, String title, String description, TaskStatus status,
                           Instant createdAt, Instant updatedAt) {
}
