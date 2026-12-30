package ldap4gin

import (
	"context"
	"fmt"
	"sync"
	"time"

	"go.opentelemetry.io/otel"
)

// New creates new authenticator using options provided
func New(opts *Options) (a *Authenticator, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	a = &Authenticator{
		mu:      &sync.Mutex{},
		Options: opts,
		tracer:  otel.Tracer("github.com/vodolaz095/ldap4gin"),
	}
	a.fields = GetDefaultFields()
	a.fields = append(a.fields, opts.ExtraFields...)
	if opts.LogDebugFunc != nil {
		a.LogDebugFunc = opts.LogDebugFunc
	} else {
		a.LogDebugFunc = DefaultLogDebugFunc
	}
	err = a.Ping(ctx)
	if err != nil {
		return nil, fmt.Errorf("error pinging ldap before connection: %w", err)
	}
	err = a.LDAPConn.Bind(a.Options.ReadonlyDN, a.Options.ReadonlyPasswd)
	if err != nil {
		return nil, fmt.Errorf("error binding to ldap: %w", err)
	}
	a.debug(ctx, "Bound as %s", a.Options.ReadonlyDN)
	return a, nil
}
