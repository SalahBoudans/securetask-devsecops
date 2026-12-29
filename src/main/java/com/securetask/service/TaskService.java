package com.securetask.service;

import com.securetask.dto.CreateTaskRequest;
import com.securetask.dto.TaskResponse;
import com.securetask.dto.UpdateTaskRequest;
import com.securetask.entity.Task;
import com.securetask.exception.TaskNotFoundException;
import com.securetask.mapper.TaskMapper;
import com.securetask.repository.TaskRepository;
import java.util.List;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@Transactional(readOnly = true)
public class TaskService {

    private final TaskRepository repository;
    private final TaskMapper mapper;

    public TaskService(TaskRepository repository, TaskMapper mapper) {
        this.repository = repository;
        this.mapper = mapper;
    }

    @Transactional
    public TaskResponse create(CreateTaskRequest request) {
        return mapper.toResponse(repository.save(mapper.toEntity(request)));
    }

    public List<TaskResponse> findAll() {
        return repository.findAll(Sort.by("id")).stream().map(mapper::toResponse).toList();
    }

    public TaskResponse findById(Long id) {
        return mapper.toResponse(requireTask(id));
    }

    @Transactional
    public TaskResponse update(Long id, UpdateTaskRequest request) {
        Task task = requireTask(id);
        mapper.updateEntity(task, request);
        // Flush before mapping so the response includes the @PreUpdate timestamp.
        repository.flush();
        return mapper.toResponse(task);
    }

    @Transactional
    public void delete(Long id) {
        repository.delete(requireTask(id));
    }

    private Task requireTask(Long id) {
        return repository.findById(id).orElseThrow(TaskNotFoundException::new);
    }
}
