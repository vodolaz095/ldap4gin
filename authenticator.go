package ldap4gin

import (
	"context"
	"fmt"
	"log"
	"math"
	"sync"
	"time"

	"github.com/gin-contrib/sessions"
	"github.com/gin-gonic/gin"
	"github.com/go-ldap/ldap/v3"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	semconv "go.opentelemetry.io/otel/semconv/v1.45.0"
	"go.opentelemetry.io/otel/trace"
)

// MetadataKeyName names key used to store user profile in request metadata
const MetadataKeyName = "ldap4gin_meta"

// SessionKeyName names key used to store user profile in session
const SessionKeyName = "ldap4gin_user"

func timeOut(ctx context.Context) (timeout int) {
	deadline, ok := ctx.Deadline()
	if ok {
		timeout = int(math.Round(time.Since(deadline).Seconds()))
	} else {
		timeout = 0
	}
	return
}

// LogDebugFunc used to define requirements for logging function
type LogDebugFunc func(ctx context.Context, format string, a ...any)

// DefaultLogDebugFunc is used for logging by default
var DefaultLogDebugFunc = func(ctx context.Context, format string, a ...any) {
	span := trace.SpanFromContext(ctx)
	if span.SpanContext().HasTraceID() {
		log.Default().Printf("ldap4gin ["+span.SpanContext().TraceID().String()+"]: "+format+"\n", a...)
	} else {
		log.Default().Printf("ldap4gin: "+format+"\n", a...)
	}
}

// Authenticator links ldap and gin context together
type Authenticator struct {
	// Options are runtime options as received from New
	Options *Options
	// LDAPConn is ldap connection being used
	LDAPConn *ldap.Conn
	// LogDebugFunc is function to log debug information
	LogDebugFunc LogDebugFunc

	currentBind string
	mu          *sync.Mutex
	fields      []string
	tracer      trace.Tracer
}

func (a *Authenticator) debug(ctx context.Context, format string, data ...any) {
	span := trace.SpanFromContext(ctx)
	span.AddEvent(fmt.Sprintf(format, data...))
	if a.Options.Debug {
		a.LogDebugFunc(ctx, format, data...)
	}
}

func (a *Authenticator) bindAsUser(initialCtx context.Context, username, password string) (user *User, err error) {
	ctx, span := a.tracer.Start(initialCtx, "ldap4gin.bindAsUser",
		trace.WithSpanKind(trace.SpanKindClient),
	)
	defer span.End()
	if !usernameRegexp.MatchString(username) {
		a.debug(ctx, "username malformed")
		err = ErrMalformed
		return
	}
	err = a.Ping(ctx)
	if err != nil {
		return nil, err
	}
	dn := fmt.Sprintf(a.Options.UserBaseTpl, username)
	span.SetAttributes(attribute.String("bind.dn", dn))
	a.debug(ctx, "preparing to bind as target user...")
	err = a.LDAPConn.Bind(dn, password)
	if err != nil {
		// wrong credentials
		if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
			a.debug(ctx, "invalid credentials")
			err = ErrInvalidCredentials
			return
		}
		// unexpected error
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
		return
	}
	a.currentBind = dn
	a.debug(ctx, "bind succeeded as %s", dn)

	// Search info about given username
	timeout := timeOut(ctx)
	searchRequest := ldap.NewSearchRequest(
		dn,                                // base DN
		ldap.ScopeBaseObject,              // scope
		ldap.NeverDerefAliases,            // DerefAliases
		0,                                 // size limit
		timeout,                           // timeout
		false,                             // types only
		fmt.Sprintf("(uid=%s)", username), // filter
		a.fields,                          // fields
		nil,                               // controls
	)
	res, err := a.LDAPConn.Search(searchRequest)
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
		return
	}
	if a.Options.Debug {
		res.PrettyPrint(2)
	}
	if len(res.Entries) == 0 {
		a.debug(ctx, "no user profile found for %s", username)
		err = ErrNotFound
		return
	}
	if len(res.Entries) > 1 {
		a.debug(ctx, "multiple user profile found for %s", username)
		err = ErrMultipleAccount
		return
	}
	a.debug(ctx, "user's profile found for %s", username)
	user, err = loadUserFromEntry(res.Entries[0])
	return
}

func (a *Authenticator) attachGroups(initialCtx context.Context, user *User) (err error) {
	if a.Options.GroupsOU == "" {
		err = fmt.Errorf("groups organization unit is not configured")
		return
	}
	if a.Options.ReadonlyDN == "" {
		err = fmt.Errorf("readonly distinguished name is not configured")
		return
	}
	if a.Options.ReadonlyPasswd == "" {
		err = fmt.Errorf("readonlyPassword password is not set")
		return
	}
	ctx, span := a.tracer.Start(initialCtx, "ldap4gin:attachGroups",
		trace.WithSpanKind(trace.SpanKindClient),
	)
	defer span.End()
	span.SetAttributes(attribute.String("bind.readonly_dn", a.Options.ReadonlyDN))
	span.SetAttributes(semconv.UserID(user.DN))
	err = a.Ping(ctx)
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
		return
	}
	if a.currentBind != a.Options.ReadonlyDN {
		a.debug(ctx, "Rebinding as readonly...")
		err = a.LDAPConn.Bind(a.Options.ReadonlyDN, a.Options.ReadonlyPasswd)
		if err != nil {
			if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
				a.debug(ctx, "invalid credentials for readonly user")
				err = ErrReadonlyWrongCredentials
				return
			}
			span.RecordError(err)
			span.SetStatus(codes.Error, err.Error())
			return
		}
		a.currentBind = a.Options.ReadonlyDN
	}
	a.debug(ctx, "bound properly as readonly")
	searchGroupsRequest := ldap.NewSearchRequest(
		a.Options.GroupsOU,     // base DN
		ldap.ScopeWholeSubtree, // scope
		ldap.DerefAlways,       // DerefAliases
		0,                      // size limit
		timeOut(ctx),           // timeout
		false,                  // types only
		fmt.Sprintf("(&(memberUid=%s))", user.UID), // filter
		defaultGroupFields,                         // fields
		nil,                                        // controls
	)
	res, err := a.LDAPConn.Search(searchGroupsRequest)
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
		return
	}
	a.debug(ctx, "groups found")
	if a.Options.Debug {
		res.PrettyPrint(2)
	}
	groups := make([]Group, len(res.Entries))
	for i := range res.Entries {
		groups[i] = Group{
			GID:         res.Entries[i].GetAttributeValue("gidNumber"),
			Name:        res.Entries[i].GetAttributeValue("cn"),
			Description: res.Entries[i].GetAttributeValue("description"),
		}
		a.debug(ctx, "user %s is member of %s %s %s",
			groups[i].GID, groups[i].Name, groups[i].Description, user.UID)
	}
	a.debug(ctx, "groups parsed and attached")
	user.Groups = groups
	span.SetAttributes(semconv.UserRoles(user.PrintGroups()))
	return
}

func (a *Authenticator) reload(initialCtx context.Context, user *User) (err error) {
	if a.Options.ReadonlyDN == "" {
		err = fmt.Errorf("readonly distinguished name is not configured")
		return
	}
	if a.Options.ReadonlyPasswd == "" {
		err = fmt.Errorf("readonlyPassword password is not set")
		return
	}
	ctx, span := a.tracer.Start(initialCtx, "ldap4gin.reload",
		trace.WithSpanKind(trace.SpanKindClient),
	)
	defer span.End()
	err = a.Ping(ctx)
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
		return
	}
	if a.currentBind != a.Options.ReadonlyDN {
		a.debug(ctx, "Rebinding as readonly...")
		err = a.LDAPConn.Bind(a.Options.ReadonlyDN, a.Options.ReadonlyPasswd)
		if err != nil {
			span.RecordError(err)
			span.SetStatus(codes.Error, err.Error())
			return
		}
		a.currentBind = a.Options.ReadonlyDN
	}
	a.debug(ctx, "Searching user profile")
	searchRequest := ldap.NewSearchRequest(
		user.DN,                           // base DN
		ldap.ScopeBaseObject,              // scope
		ldap.NeverDerefAliases,            // DerefAliases
		0,                                 // size limit
		timeOut(ctx),                      // timeout
		false,                             // types only
		fmt.Sprintf("(uid=%s)", user.UID), // filter
		a.fields,                          // fields
		nil,                               // controls
	)
	res, err := a.LDAPConn.Search(searchRequest)
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
		return
	}
	if a.Options.Debug {
		res.PrettyPrint(2)
	}
	if len(res.Entries) == 0 {
		err = ErrNotFound
		return
	}
	if len(res.Entries) > 1 {
		err = ErrMultipleAccount
		return
	}
	a.debug(ctx, "user profile is found")
	user, err = loadUserFromEntry(res.Entries[0])
	if err != nil {
		return
	}
	if a.Options.TTL > 0 {
		user.ExpiresAt = time.Now().Add(a.Options.TTL)
		a.debug(ctx, "set user %s to expire on %s",
			user.UID,
			user.ExpiresAt.Format("15:04:05"),
		)
	}
	if a.Options.ExtractGroups {
		err = a.attachGroups(ctx, user)
		if err != nil {
			return
		}
	}
	a.debug(ctx, "user profile is reloaded from ldap")
	a.debug(ctx, "user %s profile is reloaded from ldap", user.UID)
	return
}

// Logout terminates user's session
func (a *Authenticator) Logout(c *gin.Context) error {
	session := sessions.Default(c)
	session.Delete(SessionKeyName)
	return session.Save()
}

// Close closes authenticator connection to ldap
func (a *Authenticator) Close() error {
	return a.LDAPConn.Unbind()
}
