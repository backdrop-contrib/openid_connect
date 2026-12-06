OpenID Connect
==============

The OpenID Connect module provides a pluggable client for the OpenID Connect
protocol. Sites can let people register and log in through an external OpenID
Connect or OAuth 2.0 provider.

Requirements
------------

This module requires that the following modules are also enabled:

- Entity, which is included with Backdrop core.
- [Entity UI](https://github.com/backdrop-contrib/entity_ui)
- [Entity Plus](https://github.com/backdrop-contrib/entity_plus)

Installation
------------

- Install this module using the [official Backdrop CMS instructions](https://docs.backdropcms.org/documentation/extend-with-modules).

- Visit the configuration page under Administration > Configuration >
  Services > OpenID Connect (admin/config/services/openid-connect).

- Enable a client, then enter its client ID, client secret, and endpoints.

The generic client can point at any provider that publishes authorization,
token, and userinfo endpoints. Google and Keycloak clients are included.
Notes on account creation, with and without PKCE, are in the `docs` directory.

Documentation
-------------

- [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html)
- Account-creation notes in the `docs` directory of this repository.

Issues
------

Bugs and feature requests should be reported in the
[issue queue](https://github.com/backdrop-contrib/openid_connect/issues).

Current Maintainers
-------------------

- [Irina Zaks](https://github.com/irinaz).
- Seeking additional maintainers.

Credits
-------

- Ported to Backdrop CMS by [Irina Zaks](https://github.com/irinaz).
- Originally written for Drupal as
  [OpenID Connect / OAuth client](https://www.drupal.org/project/openid_connect).
- Key integration contributed by [Justin Keiser](https://github.com/keiserjb).
- README formatting contributed by
  [R. Eric Wheeler](https://github.com/sikofitt).

License
-------

This project is GPL v2 software. See the LICENSE.txt file in this directory
for the complete text.
