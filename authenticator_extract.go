package ldap4gin

import (
	"fmt"
	"time"

	"github.com/gin-contrib/sessions"
	"github.com/gin-gonic/gin"
	semconv "go.opentelemetry.io/otel/semconv/v1.45.0"
	"go.opentelemetry.io/otel/trace"
)

// Extract extracts users profile from session
func (a *Authenticator) Extract(c *gin.Context) (user *User, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	span := trace.SpanFromContext(c.Request.Context())
	userFromMeta, found := c.Get(MetadataKeyName)
	if found {
		a.debug(c.Request.Context(), "user profile extracted from metadata")
		return userFromMeta.(*User), nil
	}
	a.debug(c.Request.Context(), "extracting user profile from session")
	session := sessions.Default(c)
	ui := session.Get(SessionKeyName)
	if ui != nil {
		switch raw := ui.(type) {
		case User:
			user = &raw
		case *User:
			user = raw
		default:
			err = fmt.Errorf("unknown type")
			return
		}
		a.debug(c.Request.Context(), "User extracted from session")
		a.debug(c.Request.Context(),
			"user %s is extracted from session of %v using %s",
			user.UID, c.ClientIP(), c.GetHeader("User-Agent"))

		if user.Expired() {
			a.debug(c.Request.Context(), "user's profile %s expired on %s %s ago, refreshing...",
				user.UID, user.ExpiresAt.Format(time.Stamp),
				time.Since(user.ExpiresAt).String(),
			)
			err = a.reload(c.Request.Context(), user)
			if err != nil {
				return
			}
			a.debug(c.Request.Context(), "User session is reloaded")
			user.ExpiresAt = time.Now().Add(a.Options.TTL)
		} else {
			a.debug(c.Request.Context(), "user's profile %s is valid until %s for %s",
				user.UID, user.ExpiresAt.Format(time.Stamp),
				time.Until(user.ExpiresAt).String(),
			)
		}
		span.SetAttributes(semconv.UserID(user.DN))
		span.SetAttributes(semconv.UserRoles(user.PrintGroups()))
		session.Set(SessionKeyName, *user)
		c.Set(MetadataKeyName, user)
		err = session.Save()
	} else {
		a.debug(c.Request.Context(), "user session is not found")
		err = ErrUnauthorized
	}
	return
}
