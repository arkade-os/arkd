package handlers

import (
	"context"
	"math"
	"testing"
	"time"

	arkv1 "github.com/arkade-os/arkd/api-spec/protobuf/gen/ark/v1"
	"github.com/arkade-os/arkd/internal/core/application"
	"github.com/arkade-os/arkd/internal/core/domain"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestGetRounds(t *testing.T) {
	t.Run("valid", func(t *testing.T) {
		for _, tt := range []struct {
			name          string
			after, before int64
		}{
			{"after only", 100, 0},
			{"before only", 0, 200},
			{"both bounds", 100, 200},
			{"no bounds", 0, 0},
		} {
			t.Run(tt.name, func(t *testing.T) {
				svc := &mockRoundsAdminService{}
				handler := NewAdminHandler(svc, nil, nil, "", "")
				req := &arkv1.GetRoundsRequest{After: tt.after, Before: tt.before}

				resp, err := handler.GetRounds(t.Context(), req)
				require.NoError(t, err)
				require.Equal(t, tt.after, svc.after)
				require.Equal(t, tt.before, svc.before)
				require.Len(t, resp.GetSummaries(), 1)
				require.Equal(t, "round-1", resp.GetSummaries()[0].GetRoundId())
			})
		}
	})

	t.Run("invalid", func(t *testing.T) {
		for _, tt := range []struct {
			name          string
			after, before int64
			wantMessage   string
		}{
			{"reversed bounds", 200, 100, "invalid range"},
			{"equal bounds", 100, 100, "invalid range"},
			{"negative after", -1, 200, "invalid after (must be >= 0)"},
			{"negative before", 100, -1, "invalid before (must be >= 0)"},
		} {
			t.Run(tt.name, func(t *testing.T) {
				handler := NewAdminHandler(nil, nil, nil, "", "")
				req := &arkv1.GetRoundsRequest{After: tt.after, Before: tt.before}

				resp, err := handler.GetRounds(t.Context(), req)
				require.Nil(t, resp)
				require.Equal(t, codes.InvalidArgument, status.Code(err))
				require.Equal(t, tt.wantMessage, status.Convert(err).Message())
			})
		}
	})
}

func TestParseSettingsFinalizationLockTTL(t *testing.T) {
	for _, seconds := range []int64{-1, 0, math.MaxInt64/int64(time.Second) + 1, math.MaxInt64} {
		handler := &adminHandler{}
		_, err := handler.UpdateSettings(t.Context(), &arkv1.UpdateSettingsRequest{
			Settings: &arkv1.Settings{FinalizationLockTtl: &seconds},
		})
		require.Equal(t, codes.InvalidArgument, status.Code(err))
		require.ErrorContains(t, err, "finalization lock TTL")
	}

	for _, seconds := range []int64{1, 420, math.MaxInt64 / int64(time.Second)} {
		update, err := parseSettings(&arkv1.Settings{FinalizationLockTtl: &seconds})
		require.NoError(t, err)
		require.NotNil(t, update.FinalizationLockTTL)
		require.Equal(t, time.Duration(seconds)*time.Second, *update.FinalizationLockTTL)
	}
	update, err := parseSettings(&arkv1.Settings{})
	require.NoError(t, err)
	require.Nil(t, update.FinalizationLockTTL)
}

func TestUpdateSettingsRejectsNegativeUnsignedFields(t *testing.T) {
	handler := &adminHandler{}

	// Negative values are stored as uint64 and would invert the comparisons that
	// use them, banning or rejecting everyone.
	t.Run("ban threshold", func(t *testing.T) {
		threshold := int64(-1)
		_, err := handler.UpdateSettings(t.Context(), &arkv1.UpdateSettingsRequest{
			Settings: &arkv1.Settings{BanThreshold: &threshold},
		})
		require.Error(t, err)

		st, ok := status.FromError(err)
		require.True(t, ok)
		require.Equal(t, codes.InvalidArgument, st.Code())
		require.Contains(t, st.Message(), "invalid ban threshold")
	})

	t.Run("max op return outputs", func(t *testing.T) {
		maxOpReturnOutputs := int64(-1)
		_, err := handler.UpdateSettings(t.Context(), &arkv1.UpdateSettingsRequest{
			Settings: &arkv1.Settings{MaxOpReturnOutputs: &maxOpReturnOutputs},
		})
		require.Error(t, err)

		st, ok := status.FromError(err)
		require.True(t, ok)
		require.Equal(t, codes.InvalidArgument, st.Code())
		require.Contains(t, st.Message(), "invalid max op return outputs")
	})

	// Narrowing a locktime to uint32 inverts its meaning instead: -1 becomes a
	// ~136 years delay, which passes Settings.Validate and locks funds up.
	t.Run("locktimes", func(t *testing.T) {
		for _, tt := range []struct {
			name  string
			apply func(*arkv1.Settings, *int64)
		}{
			{"unilateral exit delay", func(s *arkv1.Settings, v *int64) { s.UnilateralExitDelay = v }},
			{"public unilateral exit delay", func(s *arkv1.Settings, v *int64) {
				s.PublicUnilateralExitDelay = v
			}},
			{"checkpoint exit delay", func(s *arkv1.Settings, v *int64) { s.CheckpointExitDelay = v }},
			{"boarding exit delay", func(s *arkv1.Settings, v *int64) { s.BoardingExitDelay = v }},
			{"vtxo tree expiry", func(s *arkv1.Settings, v *int64) { s.VtxoTreeExpiry = v }},
		} {
			t.Run(tt.name, func(t *testing.T) {
				for _, delay := range []int64{-1, math.MaxUint32 + 1} {
					settings := &arkv1.Settings{}
					tt.apply(settings, &delay)

					_, err := handler.UpdateSettings(t.Context(), &arkv1.UpdateSettingsRequest{
						Settings: settings,
					})
					require.Error(t, err)

					st, ok := status.FromError(err)
					require.True(t, ok)
					require.Equal(t, codes.InvalidArgument, st.Code())
					require.Contains(t, st.Message(), "invalid locktime")
				}
			})
		}
	})
}

func TestRevokeTokensRequiresFilter(t *testing.T) {
	handler := &adminHandler{}

	_, err := handler.RevokeTokens(t.Context(), &arkv1.RevokeTokensRequest{})
	require.Error(t, err)

	st, ok := status.FromError(err)
	require.True(t, ok)
	require.Equal(t, codes.InvalidArgument, st.Code())
	require.Contains(t, st.Message(), "at least one filter")
}

type mockRoundsAdminService struct {
	application.AdminService
	after, before int64
}

func (m *mockRoundsAdminService) GetRounds(
	_ context.Context, after, before int64, _, _, _ bool, _ int64,
) ([]domain.RoundSummary, error) {
	m.after = after
	m.before = before
	return []domain.RoundSummary{{RoundId: "round-1"}}, nil
}
