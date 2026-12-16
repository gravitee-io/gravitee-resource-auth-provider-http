## [2.0.3](https://github.com/gravitee-io/gravitee-resource-auth-provider-http/compare/2.0.2...2.0.3) (2026-12-16)


### Bug Fixes

* keep the cause when an SSL store cannot be loaded ([8bd7c8a](https://github.com/gravitee-io/gravitee-resource-auth-provider-http/commit/8bd7c8ab31951fdf55c341a374491fc8000fe51d))
* name the host, not the configured URL, when an SSL store cannot be loaded ([e77f5b0](https://github.com/gravitee-io/gravitee-resource-auth-provider-http/commit/e77f5b01dbd5a88e2d7a9bda10cc92eb6c00cc14))
* verify the authentication server certificate and hostname by default ([cccb65d](https://github.com/gravitee-io/gravitee-resource-auth-provider-http/commit/cccb65d91a85a6e63f4135f64f7fc6c77c1a89a6))

## [2.0.2](https://github.com/gravitee-io/gravitee-resource-auth-provider-http/compare/2.0.1...2.0.2) (2026-12-09)


### Bug Fixes

* let Vert.x compute the Content-Length of the authentication request body ([3326de0](https://github.com/gravitee-io/gravitee-resource-auth-provider-http/commit/3326de0ed124b7b8a5431a84a04948c0394f815a))
* reuse one HTTP client per resource instead of one per request ([fd03c9b](https://github.com/gravitee-io/gravitee-resource-auth-provider-http/commit/fd03c9baf4ff62e1633c601551e3cd630250b981))

## [2.0.1](https://github.com/gravitee-io/gravitee-resource-auth-provider-http/compare/2.0.0...2.0.1) (2026-10-22)


### Bug Fixes

* make the per-context http client map safe for concurrent event loops ([a6c7897](https://github.com/gravitee-io/gravitee-resource-auth-provider-http/commit/a6c7897fc1ba5f2d6cfbf1f95cb94ca4de8c3154))
* publish the resource options safely to the event loops ([59d3336](https://github.com/gravitee-io/gravitee-resource-auth-provider-http/commit/59d3336707a99ae3921385bde1c8534e0112405d))
* release closed http clients by creating them as uniquely named shared clients ([b8c19d2](https://github.com/gravitee-io/gravitee-resource-auth-provider-http/commit/b8c19d24dcfc00b5745c57244efd7ee509a40ce9))

# [2.0.0](https://github.com/gravitee-io/gravitee-resource-auth-provider-http/compare/1.4.0...2.0.0) (2026-06-17)


### Bug Fixes

* bump gravitee-parent (prettier and node logging) ([140cdc7](https://github.com/gravitee-io/gravitee-resource-auth-provider-http/commit/140cdc7cc9b47c5e75a3eb6dd6061a1a08ef4348))
* update circle config with updated gravitee orb ([c980298](https://github.com/gravitee-io/gravitee-resource-auth-provider-http/commit/c9802980953fd39419a2e6346952664534f83992))


### Features

* upgrade to Vertx 5 ([eea353e](https://github.com/gravitee-io/gravitee-resource-auth-provider-http/commit/eea353e02894e62b409a95f51a13dbdaaa631546))


### BREAKING CHANGES

* upgrade to vertx 5.x

# [1.4.0](https://github.com/gravitee-io/gravitee-resource-auth-provider-http/compare/1.3.2...1.4.0) (2024-07-11)


### Features

* rework schema-form to use new GioJsonSchema Ui component ([595138f](https://github.com/gravitee-io/gravitee-resource-auth-provider-http/commit/595138f9f43f6901a6397d79364161b5a33f7c73))

## [1.3.2](https://github.com/gravitee-io/gravitee-resource-auth-provider-http/compare/1.3.1...1.3.2) (2024-04-02)


### Bug Fixes

* catch ExpressionEvaluationException when using EL ([93cbe4f](https://github.com/gravitee-io/gravitee-resource-auth-provider-http/commit/93cbe4f1d262d2f718ef7ee7801dadd332d9b04f))

## [1.3.1](https://github.com/gravitee-io/gravitee-resource-auth-provider-http/compare/1.3.0...1.3.1) (2024-03-27)


### Bug Fixes

* handle EL parsing expression ([2f89e2d](https://github.com/gravitee-io/gravitee-resource-auth-provider-http/commit/2f89e2de8c50cd168b891b887c57baffef58b65a))

# [1.3.0](https://github.com/gravitee-io/gravitee-resource-auth-provider-http/compare/1.2.0...1.3.0) (2022-03-04)


### Features

* update dependencies to be compatible with 3.15.x ([21f5451](https://github.com/gravitee-io/gravitee-resource-auth-provider-http/commit/21f5451c08b9d1b355333fe6ce27126727ddd2fa))

# [1.2.0](https://github.com/gravitee-io/gravitee-resource-auth-provider-http/compare/[secure]...1.2.0) (2022-03-03)


### Features

* update dependencies to be compatible with 3.10.x ([a2a5e85](https://github.com/gravitee-io/gravitee-resource-auth-provider-http/commit/a2a5e85c5c08e5fd5fc3fbc00ccefd6448874c47))
