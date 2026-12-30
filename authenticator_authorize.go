package ldap4gin

import (
	"errors"
	"time"

	"github.com/gin-contrib/sessions"
	"github.com/gin-gonic/gin"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	semconv "go.opentelemetry.io/otel/semconv/v1.45.0"
	"go.opentelemetry.io/otel/trace"
)

// Authorize tries to find user in ldap database, check his/her password via `bind` and populate session, if password matches
func (a *Authenticator) Authorize(c *gin.Context, username, password string) (err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	span := trace.SpanFromContext(c.Request.Context())
	session := sessions.Default(c)
	span.SetAttributes(attribute.String("username.raw", username))
	a.debug(c.Request.Context(), "Binding to ldap...")
	user, err := a.bindAsUser(c.Request.Context(), username, password)
	if err != nil {
		if errors.Is(err, ErrInvalidCredentials) {
			a.debug(c.Request.Context(), "wrong credentials")
		} else {
			span.SetStatus(codes.Error, err.Error())
			span.RecordError(err)
		}
		return
	}
	a.debug(c.Request.Context(), "credentials accepted")
	span.SetAttributes(semconv.UserID(user.DN))
	if a.Options.ExtractGroups {
		a.debug(c.Request.Context(), "Loading groups...")
		err = a.attachGroups(c.Request.Context(), user)
		if err != nil {
			span.RecordError(err)
			span.SetStatus(codes.Error, err.Error())
			return
		}
		span.SetAttributes(semconv.UserRoles(user.PrintGroups()))
	}
	if a.Options.TTL > 0 {
		user.ExpiresAt = time.Now().Add(a.Options.TTL)
	}
	if a.Options.DropLDAPEntry {
		user.Entry = nil
	}
	session.Set(SessionKeyName, user)
	a.debug(c.Request.Context(), "user is extracted from LDAP, preparing to save session")
	err = session.Save()
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
		return
	}
	a.debug(c.Request.Context(), "session is saved")
	return err
}
