package wait

// Complete implementation of condition-based waiting utilities.
// From a test infrastructure cleanup: fixed 15 flaky tests by replacing
// arbitrary timeouts with condition polling.

import (
	"fmt"
	"time"
)

// EventType identifies the kind of event stored by ThreadManager.
type EventType string

const (
	EventToolCall   EventType = "TOOL_CALL"
	EventToolResult EventType = "TOOL_RESULT"
	EventAgentReply EventType = "AGENT_MESSAGE"
)

// Event is one item stored in a thread.
type Event struct {
	Type EventType
	Data map[string]string
}

// ThreadManager exposes the events recorded for a thread.
type ThreadManager interface {
	GetEvents(threadID string) []Event
}

// WaitForEvent waits for the first event of eventType to appear in the thread.
func WaitForEvent(
	mgr ThreadManager,
	threadID string,
	eventType EventType,
	timeout time.Duration,
) (Event, error) {
	return waitFor(mgr, threadID, func(events []Event) (Event, bool) {
		for _, event := range events {
			if event.Type == eventType {
				return event, true
			}
		}
		return Event{}, false
	}, fmt.Sprintf("%s event", eventType), timeout)
}

// WaitForEventCount waits until at least count events of eventType exist.
func WaitForEventCount(
	mgr ThreadManager,
	threadID string,
	eventType EventType,
	count int,
	timeout time.Duration,
) ([]Event, error) {
	var matching []Event
	_, err := waitFor(mgr, threadID, func(events []Event) (struct{}, bool) {
		matching = matching[:0]
		for _, event := range events {
			if event.Type == eventType {
				matching = append(matching, event)
			}
		}
		return struct{}{}, len(matching) >= count
	}, fmt.Sprintf("%d %s events", count, eventType), timeout)
	if err != nil {
		return nil, fmt.Errorf("got %d: %w", len(matching), err)
	}
	return matching, nil
}

// WaitForEventMatch waits for the first event accepted by predicate.
func WaitForEventMatch(
	mgr ThreadManager,
	threadID string,
	predicate func(Event) bool,
	description string,
	timeout time.Duration,
) (Event, error) {
	return waitFor(mgr, threadID, func(events []Event) (Event, bool) {
		for _, event := range events {
			if predicate(event) {
				return event, true
			}
		}
		return Event{}, false
	}, description, timeout)
}

func waitFor[T any](
	mgr ThreadManager,
	threadID string,
	match func([]Event) (T, bool),
	description string,
	timeout time.Duration,
) (T, error) {
	deadline := time.Now().Add(timeout)
	for {
		if result, ok := match(mgr.GetEvents(threadID)); ok {
			return result, nil
		}
		if time.Now().After(deadline) {
			var zero T
			return zero, fmt.Errorf("timeout waiting for %s after %s", description, timeout)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
