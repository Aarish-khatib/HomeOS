//go:build !linux

package dataexport

import (
	"context"
	"errors"
)

func export(context.Context, Options) (Result, error) {
	return Result{}, errors.New("HomeOS data export is supported only on Linux")
}
