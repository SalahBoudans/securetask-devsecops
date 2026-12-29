package com.securetask.exception;

public class TaskNotFoundException extends RuntimeException {

    public TaskNotFoundException() {
        super("Tâche introuvable.");
    }
}
