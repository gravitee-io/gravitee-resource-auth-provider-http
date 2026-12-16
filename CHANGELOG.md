# [1.6.0](https://github.com/gravitee-io/gravitee-resource-auth-provider-http/compare/1.5.1...1.6.0) (2026-12-16)


### Bug Fixes

* keep the cause when an SSL store cannot be loaded ([b7354c0](https://github.com/gravitee-io/gravitee-resource-auth-provider-http/commit/b7354c0d0e630fb4be4cebc2be32af79d0e5afde))
* name the host, not the configured URL, when an SSL store cannot be loaded ([cd32d78](https://github.com/gravitee-io/gravitee-resource-auth-provider-http/commit/cd32d786a65c9ac10ce2b68140bb9219943d469f))
* verify the authentication server certificate and hostname by default ([cd99f0a](https://github.com/gravitee-io/gravitee-resource-auth-provider-http/commit/cd99f0ab55178e1ac52a9b62dfa10a5c509ccaee))


### Features

* configure the SSL settings of the authentication server connection ([660f88c](https://github.com/gravitee-io/gravitee-resource-auth-provider-http/commit/660f88cce0360b1a4a439a7ca280ca6e8b3c725c))

## [1.5.1](https://github.com/gravitee-io/gravitee-resource-auth-provider-http/compare/1.5.0...1.5.1) (2026-12-09)


### Bug Fixes

* let Vert.x compute the Content-Length of the authentication request body ([8ed6fa2](https://github.com/gravitee-io/gravitee-resource-auth-provider-http/commit/8ed6fa27b6dd6e6716749bf2aeddfc1f50155efa))
* reuse one HTTP client per resource instead of one per request ([6439273](https://github.com/gravitee-io/gravitee-resource-auth-provider-http/commit/6439273ba29c7f52a29442cd7ba06fc76e353ff9))

# [1.5.0](https://github.com/gravitee-io/gravitee-resource-auth-provider-http/compare/1.4.0...1.5.0) (2026-09-22)


### Features

* build against the JDK 21 line ([fe25cfe](https://github.com/gravitee-io/gravitee-resource-auth-provider-http/commit/fe25cfeefaec666cf11b27c37798b2b6953a1014))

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
