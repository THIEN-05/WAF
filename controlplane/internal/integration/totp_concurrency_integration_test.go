//go:build integration

package integration

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/example/wafplatform/controlplane/internal/auth"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

func TestTOTPConcurrentCodeReplayIsRejectedIntegration(t *testing.T) {
	ctx, admin, app, _, cleanup := siteIntegrationBase(t)
	userID, _ := registerSiteIntegrationUser(t, ctx, admin, app, nil, cleanup, "totp-race")
	var email string
	if err := admin.QueryRow(ctx, `SELECT email FROM public.users WHERE id=$1`, userID).Scan(&email); err != nil {
		t.Fatalf("load TOTP fixture email: %v", err)
	}
	svc := newAuthService(t, app, nil, &captureMailer{messages: make(chan capturedMail, 2)})
	now := time.Unix(1_800_000_000/30*30, 0).UTC()
	svc.Clock = func() time.Time { return now }
	secret, _, err := svc.CreateTOTP(ctx, userID)
	if err != nil {
		t.Fatalf("create TOTP secret: %v", err)
	}
	codeAt := func(at time.Time) string {
		t.Helper()
		code, codeErr := totp.GenerateCodeCustom(secret, at, totp.ValidateOpts{Period: 30, Skew: 0, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
		if codeErr != nil {
			t.Fatalf("generate TOTP code: %v", codeErr)
		}
		return code
	}
	if !svc.EnableTOTP(ctx, userID, codeAt(now)) {
		t.Fatal("enable TOTP with current code failed")
	}
	now = now.Add(30 * time.Second)
	replayCode := codeAt(now)

	start := make(chan struct{})
	results := make(chan error, 2)
	var workers sync.WaitGroup
	for i := 0; i < 2; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			<-start
			_, loginErr := svc.Login(ctx, email, "a correct horse battery staple", "totp-concurrent", "", replayCode, "")
			results <- loginErr
		}()
	}
	close(start)
	workers.Wait()
	close(results)

	successes, rejected := 0, 0
	for loginErr := range results {
		switch {
		case loginErr == nil:
			successes++
		case errors.Is(loginErr, auth.ErrCredentials):
			rejected++
		default:
			t.Fatalf("concurrent TOTP login returned unexpected error: %v", loginErr)
		}
	}
	if successes != 1 || rejected != 1 {
		t.Fatalf("same TOTP code concurrently used: successes=%d rejected=%d, want 1 and 1", successes, rejected)
	}
}
