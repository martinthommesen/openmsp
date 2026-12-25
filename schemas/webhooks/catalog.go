// Package webhooks shares the available subscription choices between the
// control plane, the web console and the offline demo.
package webhooks

import (
	_ "embed"
	"encoding/json"
	"slices"
)

//go:embed catalog.json
var catalog []byte

var byAPI = func() map[string][]string {
	var c struct {
		APIs   []struct{ Code, Topic string }
		Events map[string][]struct{ Type string }
	}
	if err := json.Unmarshal(catalog, &c); err != nil {
		panic(err)
	}
	index := make(map[string][]string, len(c.APIs))
	for _, api := range c.APIs {
		events := c.Events[api.Topic]
		if api.Code == "" || len(events) == 0 || index[api.Code] != nil {
			panic("invalid webhook API " + api.Code)
		}
		for _, event := range events {
			if event.Type == "" || slices.Contains(index[api.Code], event.Type) {
				panic("invalid webhook event for " + api.Code)
			}
			index[api.Code] = append(index[api.Code], event.Type)
		}
	}
	return index
}()

func Types(code string) []string       { return slices.Clone(byAPI[code]) }
func Publishes(code string) bool       { return len(byAPI[code]) != 0 }
func Supports(code, event string) bool { return slices.Contains(byAPI[code], event) }
