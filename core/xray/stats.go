package xray

import (
	vCore "github.com/Designdocs/N2X/core"
	"github.com/xtls/xray-core/app/stats"
	artxstats "github.com/xtls/xray-core/proxy/artx"
)

var _ vCore.RuntimeStatsProvider = (*Xray)(nil)

func (c *Xray) RuntimeStats(tag string) vCore.RuntimeStats {
	if c == nil {
		return artXRuntimeStats(nil, tag)
	}
	var manager *stats.Instance
	if c.Server != nil {
		manager = c.Server.Stats
	}
	result := artXRuntimeStats(manager, tag)
	state := c.nativeUDPStatus(tag)
	result.ArtX.RequestedUDPMode = state.RequestedMode
	result.ArtX.ActiveUDPMode = state.ActiveMode
	result.ArtX.NativeListenerReady = state.ListenerReady
	result.ArtX.NativeCleanupFailures = state.CleanupFailure
	result.ArtX.NativeCleanupMillis = state.CleanupMillis
	result.ArtX.LastErrorCode = state.LastErrorCode
	result.ArtX.LastErrorUnix = state.LastErrorUnix
	return result
}

func artXRuntimeStats(manager *stats.Instance, tag string) vCore.RuntimeStats {
	snapshot := artxstats.RuntimeStatsFromManager(manager, tag)
	return vCore.RuntimeStats{
		ActiveConnections: snapshot.ActiveConnections,
		TotalConnections:  snapshot.TotalConnections,
		ArtX: &vCore.ArtXRuntimeStats{
			AuthenticationSuccess: snapshot.AuthenticationSuccess,
			AuthenticationFailure: snapshot.AuthenticationFailure,
			ReplayRejected:        snapshot.ReplayRejected,
			FallbackHits:          snapshot.FallbackHits,
			FallbackErrors:        snapshot.FallbackErrors,
			FlowControlNegotiated: snapshot.FlowControlNegotiated,
			// The core's histogram is artx.MaxWindowScale+1 long and vCore
			// restates that width as ArtXFlowControlScaleBuckets. Copying
			// element-wise makes a future core-side widening a compile
			// error here rather than a silently truncated report.
			FlowControlScales: [vCore.ArtXFlowControlScaleBuckets]uint64{
				snapshot.FlowControlScales[0],
				snapshot.FlowControlScales[1],
				snapshot.FlowControlScales[2],
				snapshot.FlowControlScales[3],
				snapshot.FlowControlScales[4],
			},
			FlowControlPressureCeiling: snapshot.FlowControlPressureCeiling,
			FlowControlAutoFallback:    snapshot.FlowControlAutoFallback,
			NativeActive:               snapshot.NativeActive,
			NativeAccepted:             snapshot.NativeAccepted,
			NativeRejected:             snapshot.NativeRejected,
			NativeDatagramsUp:          snapshot.NativeDatagramsUp,
			NativeDatagramsDown:        snapshot.NativeDatagramsDown,
			NativeBytesUp:              snapshot.NativeBytesUp,
			NativeBytesDown:            snapshot.NativeBytesDown,
			NativeTransportErrors:      snapshot.NativeTransportErrors,
			NativeTargetErrors:         snapshot.NativeTargetErrors,
		},
	}
}
