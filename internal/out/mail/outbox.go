package mail

import (
	"context"
	"fmt"
	"os"
)

// Outbox is a private development mailbox. Only loopback test processes can select it.
type Outbox struct{ Directory string }

func (o Outbox) SendConfirmation(ctx context.Context, address, link string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.MkdirAll(o.Directory, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(o.Directory, "confirmation-*.txt")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(f, "To: %s\n\n%s\n", address, link)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
	return err
}
