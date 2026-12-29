package com.securetask.mapper;

import com.securetask.dto.CreateTaskRequest;
import com.securetask.dto.TaskResponse;
import com.securetask.dto.UpdateTaskRequest;
import com.securetask.entity.Task;
import org.springframework.stereotype.Component;

@Component
public class TaskMapper {

    public Task toEntity(CreateTaskRequest request) {
        return new Task(request.title(), request.description());
    }

    public void updateEntity(Task task, UpdateTaskRequest request) {
        task.update(request.title(), request.description(), request.status());
    }

    public TaskResponse toResponse(Task task) {
        return new TaskResponse(task.getId(), task.getTitle(), task.getDescription(),
                task.getStatus(), task.getCreatedAt(), task.getUpdatedAt());
    }
}
