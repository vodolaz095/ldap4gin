# ldap4gin
Authenticator for gin framework using ldap server

[![Go Report Card](https://goreportcard.com/badge/github.com/vodolaz095/ldap4gin)](https://goreportcard.com/report/github.com/vodolaz095/ldap4gin)
[![GoDoc](https://pkg.go.dev/badge/github.com/vodolaz095/ldap4gin?status.svg)](https://pkg.go.dev/github.com/vodolaz095/ldap4gin?tab=doc)


# Advertisement
You can support development of this module by sending me money directly
https://www.tinkoff.ru/rm/ostroumov.anatoliy2/4HFzm76801/

# Installing

Usual way for go module

```shell

go get -u github.com/vodolaz095/ldap4gin

```

Code was tested against popular [osixia/openldap:1.4.0](https://hub.docker.com/r/osixia/openldap) container,
with records generated using [ldapaccountmanager/lam](https://hub.docker.com/r/ldapaccountmanager/lam) web ui.

# Example
Working example is published in `example/` subdirectory of this repo.
In order to get working ldap server you need to start it with
[docker compose up -d](https://docs.docker.com/compose/install/) and then edit users and groups in 
[LDAP Account Manager](https://github.com/LDAPAccountManager/lam) on http://127.0.0.1:8085/lam/templates/login.php

See [example.go](example%2Fexample.go)

How it works?
============================

You can read [very good article in Russian language describing authentication process via LDAP](https://vodolaz095.ru/nodejs-openldap/).

Shortly, these steps are performed in this module:

1. we build DN using `username` parameter provided and `UserBaseTpl` of options

```go

    authenticator, err := ldap4gin.New(ldap4gin.Options{
        Debug:            gin.IsDebugging(),
        ConnectionString: "ldap://127.0.0.1:389",
        UserBaseTpl:      "uid=%s,ou=people,dc=vodolaz095,dc=life",
        TLS:              &tls.Config{}, // nearly sane default values
        StartTLS:         false,
        ExtraFields:      []string{"l"}, // get location too
       // DropLDAPEntry removes *ldap.Entry from users profile since it can exceed 4096 byte limit
       // for secured cookie session storage. Disabled (false) by default
       DropLDAPEntry: false,
    })

    // some code

    // in gin handler
    err = authenticator.Authorize(c, username, password)

```

  like this: `uid=vodolaz095,ou=people,dc=vodolaz095,dc=life`.

2. we try to perform bind using `DN` and `password`

```go

    authenticator.LDAPConn.Bind(dn, password)

```

3. if we succeeded, it means user provided good password, and we can try to extract user profile calling this query:

```go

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


```

4. After we extract data, we marshal it in User object, and store it in session using `gob` encoding. Its is worth notice
   that sometimes profile size is too big for session storage, and it can be wise not to store all users fields in session

5. If we enable extraction of groups by setting  `ExtractGroups:true`, we will also perform bind by specual user
   with readonly access to all database in order to load groups of user we want to authenticate

# Testing 

1. `docker compose up -d`
2. Create test user account in LAM - http://127.0.0.1:8085/lam/templates/login.php, default password is `someRandomPasswordToMakeHackersSad22223338888`
3. Set test user's username and password as environment variables `TEST_LDAP_USERNAME` and `TEST_LDAP_PASSWORD` 
4. Run tests by `make check`
5. Run example my `make start` and try to authorize as test user
6. Observe traces in Jaeger on http://127.0.0.1:16686/ for app `ldap4gin_example`

![spans.png](docs%2Fspans.png)

Default OpenLDAP (from docker container) users credentials are:

| Username | Password   | Emails                                       |
|----------|------------|----------------------------------------------|
| user1    | test321    | user1@vodolaz095.ru                          |
| user2    | test321    | user2@vodolaz095.ru                          |
| user3    | test321    | user3@vodolaz095.ru, user3_bis@vodolaz095.ru |




# MIT License

Copyright (c) 2021 Anatolij Ostroumov

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
