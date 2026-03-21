package unit_test

import (
	"errors"
	"testing"

	"umpc/internal/protocol/coordinator"
)

// TestErrorFunctions tests all error constructor functions
func TestErrorFunctions(t *testing.T) {
	// Test ErrNilValue
	err := coordinator.ErrNilValue("test_field")
	if err == nil {
		t.Fatal("ErrNilValue returned nil")
	}
	if err.Error() == "" {
		t.Error("ErrNilValue error message is empty")
	}

	// Test ErrEmptyValue
	err = coordinator.ErrEmptyValue("test_field")
	if err == nil {
		t.Fatal("ErrEmptyValue returned nil")
	}

	// Test ErrInvalidValue
	err = coordinator.ErrInvalidValue("test_field", "invalid reason")
	if err == nil {
		t.Fatal("ErrInvalidValue returned nil")
	}

	// Test ErrMismatch
	err = coordinator.ErrMismatch("test_field", "expected", "actual")
	if err == nil {
		t.Fatal("ErrMismatch returned nil")
	}

	// Test ErrTooLarge
	err = coordinator.ErrTooLarge("test_field", 100, 50)
	if err == nil {
		t.Fatal("ErrTooLarge returned nil")
	}

	// Test ErrTooSmall
	err = coordinator.ErrTooSmall("test_field", 5, 10)
	if err == nil {
		t.Fatal("ErrTooSmall returned nil")
	}

	// Test ErrOperationFailed
	originalErr := errors.New("original error")
	err = coordinator.ErrOperationFailed("test_operation", originalErr)
	if err == nil {
		t.Fatal("ErrOperationFailed returned nil")
	}
	if !errors.Is(err, originalErr) {
		t.Error("ErrOperationFailed should wrap original error")
	}

	// Test ErrNotReady
	err = coordinator.ErrNotReady("test_resource", "not initialized")
	if err == nil {
		t.Fatal("ErrNotReady returned nil")
	}

	// Test ErrNotFound
	err = coordinator.ErrNotFound("test_resource")
	if err == nil {
		t.Fatal("ErrNotFound returned nil")
	}

	// Test ErrAlreadyExists
	err = coordinator.ErrAlreadyExists("test_resource")
	if err == nil {
		t.Fatal("ErrAlreadyExists returned nil")
	}
}

// TestErrorMessages tests that error messages are informative
func TestErrorMessages(t *testing.T) {
	err := coordinator.ErrNilValue("test_field")
	msg := err.Error()
	if msg == "" {
		t.Error("Error message should not be empty")
	}
	if len(msg) < 10 {
		t.Error("Error message should be descriptive")
	}
}

// TestErrorWrapping tests error wrapping functionality
func TestErrorWrapping(t *testing.T) {
	originalErr := errors.New("original error")
	wrappedErr := coordinator.ErrOperationFailed("operation", originalErr)

	// Check that error can be unwrapped
	if !errors.Is(wrappedErr, originalErr) {
		t.Error("Wrapped error should be unwrappable")
	}
}

