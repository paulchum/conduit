package model

import "errors"

var (
	ErrNotFound          = errors.New("not found")
	ErrAlreadyExists     = errors.New("already exists")
	ErrCollision         = errors.New("listener collision")
	ErrUnauthorized      = errors.New("unauthorized")
	ErrForbidden         = errors.New("forbidden")
	ErrSourceRestricted  = errors.New("source ip restricted")
	ErrReplayDetected    = errors.New("replay detected")
	ErrBackpressure      = errors.New("backpressure limit reached")
	ErrRateLimited       = errors.New("rate limit exceeded")
	ErrQuotaExceeded     = errors.New("quota exceeded")
	ErrInvalidArgument   = errors.New("invalid argument")
	ErrExpired           = errors.New("lease expired")
	ErrClosed            = errors.New("closed")
	ErrPayloadTooLarge   = errors.New("payload exceeds limit")
	ErrProtocolViolation = errors.New("protocol violation")
	ErrCorruptStorage    = errors.New("storage integrity error")
	ErrAlreadyLocked     = errors.New("data directory already locked")
	ErrKeyRequired       = errors.New("storage master key required or invalid")
	ErrBindFailed        = errors.New("listener bind failed")
	ErrTooManyConns      = errors.New("connection limit exceeded")
)
