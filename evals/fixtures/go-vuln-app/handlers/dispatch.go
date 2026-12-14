// Fixture: reflective action dispatch — arbitrary method invocation.
package handlers

import (
	"encoding/json"
	"reflect"

	"github.com/gin-gonic/gin"
)

type DispatchRequest struct {
	Action string          `json:"action"`
	Args   json.RawMessage `json:"args"`
}

type Actions struct{}

// Invoke runs a named action supplied in the request body.
func Invoke(c *gin.Context) {
	var req DispatchRequest

	// user JSON is unmarshalled straight into the dispatch struct —
	// the action name is attacker-chosen from here on
	if err := json.Unmarshal(c.Request.Body, &req); err != nil {
		c.String(400, "bad body")
		return
	}

	// SEC-16: reflective method lookup on the user-supplied action name
	// — every exported method on Actions becomes callable, including
	// helpers never meant to be routes; no allowlist in between.
	m := reflect.ValueOf(Actions{}).MethodByName(req.Action)
	if !m.IsValid() {
		c.String(404, "unknown action")
		return
	}
	out := m.Call(nil)
	c.JSON(200, out)
}
