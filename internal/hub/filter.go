package hub

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/martinthommesen/openmsp/schemas/webhooks"
)

// Filter keeps the envelope type separate from free text in event data.
type Filter struct {
	eventType string
	contains  string
}

func ParseFilter(api, query string) (Filter, error) {
	if query == "" {
		return Filter{}, nil
	}
	terms, err := url.ParseQuery(query)
	if err != nil || len(terms) == 0 {
		return Filter{}, errors.New("expected a URL-encoded query with eventType or contains")
	}
	for key, values := range terms {
		if key != "eventType" && key != "contains" {
			return Filter{}, errors.New("only eventType and contains are supported")
		}
		if len(values) != 1 || !utf8.ValidString(values[0]) || strings.TrimSpace(values[0]) == "" {
			return Filter{}, fmt.Errorf("provide one nonempty %s", key)
		}
	}
	event := terms.Get("eventType")
	if event != "" && !webhooks.Supports(api, event) {
		return Filter{}, fmt.Errorf("select an event type published by %s", api)
	}
	return Filter{eventType: event, contains: strings.ToLower(terms.Get("contains"))}, nil
}

func (f Filter) Matches(eventType string, data []byte) bool {
	return (f.eventType == "" || f.eventType == eventType) && (f.contains == "" || strings.Contains(strings.ToLower(string(data)), f.contains))
}
