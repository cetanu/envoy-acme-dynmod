# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.3](https://github.com/cetanu/envoy-acme-dynmod/compare/v0.4.2...v0.4.3) - 2026-12-23

### Other

- build both x86_64 and aarch64 dynamic module artifacts

## [0.4.2](https://github.com/cetanu/envoy-acme-dynmod/compare/v0.4.1...v0.4.2) - 2026-12-03

### Added

- make certificate key algorithm configurable (default ECDSA P-384)

## [0.4.1](https://github.com/cetanu/envoy-acme-dynmod/compare/v0.2.0...v0.4.1) - 2026-11-13

### Fixed

- gracefully handle invalid path

### Other

- *(release)* seal releases after draft assets are attached
- document filesystem SDS bootstrap
