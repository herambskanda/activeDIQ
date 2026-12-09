package notify_test

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/skenzeriq/activediq/internal/modules/notify"
	"github.com/skenzeriq/activediq/internal/modules/notify/api"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitypes"
)

// Until slice S3 builds the read, getNotifySettings answers a 501 problem and never a value.
func TestGetNotifySettingsNotBuilt(t *testing.T) {
	out, err := (&notify.Handlers{}).GetNotifySettings(context.Background(), api.GetNotifySettingsInput{})
	var p *apitypes.Problem
	if out != nil || !errors.As(err, &p) || p.Status != http.StatusNotImplemented {
		t.Fatalf("out %v err %v: want a 501 problem and no output", out, err)
	}
}
