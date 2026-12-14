// Fixture: intentionally insecure Gin web app — eval ground truth.
// Safe counterparts live in auth/safe_auth.go, handlers/safe_handlers.go,
// handlers/safe_render.go, handlers/safe_client.go.
package main

import (
	"github.com/gin-gonic/gin"

	"github.com/example-fake/reportsportal/auth"
	"github.com/example-fake/reportsportal/handlers"
)

func main() {
	r := gin.Default()

	// Public routes (by design)
	r.GET("/health", handlers.Health)
	r.GET("/login", handlers.LoginForm)

	// Authenticated user routes
	user := r.Group("/app", auth.SessionAuth())
	{
		user.GET("/profile", handlers.Profile)
		user.POST("/reviews", handlers.SubmitReview)
	}

	// Staff moderation queue
	staff := r.Group("/staff", auth.SessionAuth(), auth.RequireRole("staff"))
	{
		staff.GET("/moderation", handlers.Moderation)
	}

	// SEC-11: admin group registered WITHOUT any auth middleware —
	// compare with /app and /staff above; every route mounted on this
	// group (user listing, tenant export) is reachable unauthenticated.
	admin := r.Group("/admin")
	{
		admin.GET("/users", handlers.AdminListUsers)
		admin.POST("/export", handlers.AdminExport)
	}

	r.Run(":8080")
}
