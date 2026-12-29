package node

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Designdocs/N2X/api/panel"
	"github.com/Designdocs/N2X/common/task"
	"github.com/Designdocs/N2X/conf"
	vCore "github.com/Designdocs/N2X/core"
	"github.com/Designdocs/N2X/limiter"
	log "github.com/sirupsen/logrus"
)

type Controller struct {
	domainStop, domainDone    chan struct{}
	domainAnswerRunning       atomic.Bool
	domainAnswerDone          sync.WaitGroup
	publicWebsites            *publicSnellWebsites
	websites                  *snellWebsites
	websiteLease              *snellWebsiteLease
	websiteOrigin             panel.SnellWebsiteFallback
	websiteTLS                uint16
	server                    vCore.Core
	apiClient                 *panel.Client
	tag                       string
	limiter                   *limiter.Limiter
	limiterRef                atomic.Pointer[limiter.Limiter]
	traffic                   map[string]int64
	userList                  []panel.UserInfo
	userReportMu              sync.Mutex
	monitorMu                 sync.Mutex
	syncStop                  chan struct{}
	closed                    atomic.Bool
	dynamicPolicyPeriodic     *task.Task
	reportedDeviceUsers       map[int]struct{}
	aliveMap                  map[int]int
	aliveMu                   sync.RWMutex
	info                      *panel.NodeInfo
	nodeInfoMonitorPeriodic   *task.Task
	userReportPeriodic        *task.Task
	renewCertPeriodic         *task.Task
	dynamicSpeedLimitPeriodic *task.Task
	onlineIpReportPeriodic    *task.Task
	nodeStatusReportPeriodic  *task.Task
	nodeMetricsReportPeriodic *task.Task
	httpsRedirectManager      *httpsRedirectManager

	// artXPressureCancel stops the host-pressure sampler that feeds the
	// ArtX auto flow-control governor. Nil when no sampler is running,
	// which is every node that is not native ArtX wire. Touched only from
	// the controller's own lifecycle calls, which run serialised.
	artXPressureCancel context.CancelFunc

	// cumulative byte counters maintained by reportUserTrafficTask and
	// drained by reportNodeMetricsTask to derive inbound/outbound rates
	totalUploadBytes    atomic.Int64
	totalDownloadBytes  atomic.Int64
	lastMetricsUpload   int64
	lastMetricsDownload int64
	lastMetricsAt       time.Time

	*conf.Options
}

// NewController return a Node controller with default parameters.
func NewController(
	server vCore.Core,
	api *panel.Client,
	config *conf.Options,
	redirectManager *httpsRedirectManager,
) *Controller {
	controller := &Controller{
		server:               server,
		websites:             &snellWebsites{},
		Options:              config,
		apiClient:            api,
		httpsRedirectManager: redirectManager,
	}
	return controller
}

// Start implement the Start() function of the service interface
func (c *Controller) Start() error {
	return c.start(nil)
}

func (c *Controller) start(prepared *panel.PreparedNode) error {
	var node *panel.NodeInfo
	var err error
	rosterApplied := false
	defer func() {
		if !rosterApplied {
			c.apiClient.InvalidateUserListCache()
			c.apiClient.InvalidateNodeInfoCache()
		}
	}()
	if prepared != nil {
		node, err = c.apiClient.RestorePrepared(prepared)
		if err != nil {
			return startError(StagePanel, "restore prepared node: %w", err)
		}
		c.userList = prepared.Users
		c.aliveMap = cloneAliveMap(prepared.Devices.Alive)
	} else {
		node, err = c.apiClient.GetNodeInfo()
		if err != nil {
			return startError(StagePanel, "get node info error: %w", err)
		}
		if node == nil {
			return startError(StagePanel, "missing initial node configuration")
		}
		c.userList, err = c.apiClient.GetUserList()
		if err != nil {
			return startError(StagePanel, "get user list error: %w", err)
		}
		c.aliveMap, err = c.apiClient.GetUserAlive()
		if err != nil {
			return startError(StagePanel, "failed to get user alive list: %w", err)
		}
		c.aliveMap = cloneAliveMap(c.aliveMap)
	}
	if c.userList == nil {
		return startError(StagePanel, "get user list error: no usable user list")
	}
	if len(c.Options.Name) == 0 {
		c.tag = c.buildNodeTag(node)
	} else {
		c.tag = c.Options.Name
	}

	// add limiter
	l := limiter.AddLimiter(c.tag, &c.LimitConfig, c.userList, c.aliveMap)
	c.applyDeviceLimitPolicy(l, node)
	// add rule limiter
	if err = l.UpdateRule(&node.Rules); err != nil {
		return startError(StageCore, "update rule error: %w", err)
	}
	c.limiter = l
	c.limiterRef.Store(l)
	if err := c.configureDynamicSpeed(node); err != nil {
		return startError(StagePanel, "dynamic speed policy: %w", err)
	}
	c.apiClient.SetAliveUpdateHook(c.setAliveMap)
	c.apiClient.SetKickedUpdateHook(c.setKickedMap)
	if prepared != nil {
		c.setKickedMap(prepared.Devices.Kicked)
	}
	if node.Security == panel.Tls {
		err = c.requestCert(node)
		if err != nil {
			return startError(StageCert, "request cert error: %w", err)
		}
	}
	c.reservePublicWebPort(node)
	website, err := c.prepareSnellWebsite(node)
	if err != nil {
		return startError(StageCert, "prepare Snell website: %w", err)
	}
	defer website.discard()
	c.prepareHTTPSRedirect(node)
	// Add new tag
	err = c.server.AddNode(c.tag, node, c.Options)
	if err != nil {
		return startError(StageCore, "add new node error: %w", err)
	}
	added, err := c.server.AddUsers(&vCore.AddUsersParams{
		Tag:      c.tag,
		Users:    c.userList,
		NodeInfo: node,
	})
	if err != nil {
		return startError(StageCore, "add users error: %w", err)
	}
	log.WithField("tag", c.tag).Infof("Added %d new users", added)
	c.limiter.AcknowledgeDynamicExemptions(c.apiClient.UserExemptionsRevision())
	website.apply(c)
	rosterApplied = true
	c.info = node
	// The rate table has to be published before the sampler starts feeding
	// pressure: a governor ceiling with no per-user rates would size every
	// window from the default rate instead of the user's plan.
	c.publishArtXUserRates()
	c.refreshHTTPSRedirect(node)
	c.syncPublicWebsite(node)
	c.startDomainUsage()
	c.startTasks(node)
	return nil
}

// Close implement the Close() function of the service interface
func (c *Controller) Close() error {
	if c.closed.Swap(true) {
		return nil
	}
	c.apiClient.SetSyncWakeHook(nil)
	if c.syncStop != nil {
		close(c.syncStop)
	}
	c.monitorMu.Lock()
	defer c.monitorMu.Unlock()
	defer func() { c.closeDomainUsage(); c.domainAnswerDone.Wait() }()
	if active := c.limiterRef.Swap(nil); active != nil {
		active.StopDynamicSampling()
	}
	c.apiClient.SetAliveUpdateHook(nil)
	c.apiClient.SetKickedUpdateHook(nil)
	defer c.syncPublicWebsite(nil)
	c.websiteLease.release()
	c.websiteLease = nil
	c.stopArtXPressureSampler()
	c.clearArtXUserRates()
	limiter.DeleteLimiter(c.tag)
	if c.nodeInfoMonitorPeriodic != nil {
		c.nodeInfoMonitorPeriodic.Close()
	}
	if c.userReportPeriodic != nil {
		c.userReportPeriodic.Close()
	}
	if c.renewCertPeriodic != nil {
		c.renewCertPeriodic.Close()
	}
	if c.dynamicSpeedLimitPeriodic != nil {
		c.dynamicSpeedLimitPeriodic.Close()
	}
	if c.dynamicPolicyPeriodic != nil {
		c.dynamicPolicyPeriodic.Close()
	}
	if c.onlineIpReportPeriodic != nil {
		c.onlineIpReportPeriodic.Close()
	}
	if c.nodeStatusReportPeriodic != nil {
		c.nodeStatusReportPeriodic.Close()
	}
	if c.nodeMetricsReportPeriodic != nil {
		c.nodeMetricsReportPeriodic.Close()
	}
	err := c.server.DelNode(c.tag)
	if err != nil {
		return fmt.Errorf("del node error: %s", err)
	}
	return nil
}

func (c *Controller) buildNodeTag(node *panel.NodeInfo) string {
	return fmt.Sprintf("[%s]-%s:%d", c.apiClient.APIHost, node.Type, node.Id)
}

func (c *Controller) setAliveMap(alive map[int]int) {
	snapshot := cloneAliveMap(alive)
	c.aliveMu.Lock()
	c.aliveMap = snapshot
	c.aliveMu.Unlock()

	if active := c.limiterRef.Load(); active != nil {
		active.UpdateAliveList(snapshot)
	}
}

func (c *Controller) setKickedMap(kicked map[int]map[string]int64) {
	if active := c.limiterRef.Load(); active != nil {
		active.MergeKickedList(kicked)
	}
}

func (c *Controller) activeUserCount() int {
	c.aliveMu.RLock()
	defer c.aliveMu.RUnlock()
	return len(c.aliveMap)
}

// activeConnectionCount samples the live online-IP count from the limiter for
// the node metrics popup. Returns 0 before the limiter is wired so an early
// metrics tick cannot panic.
func (c *Controller) activeConnectionCount() int {
	active := c.limiterRef.Load()
	if active == nil {
		return 0
	}
	return active.CountOnlineIP()
}

func cloneAliveMap(alive map[int]int) map[int]int {
	cloned := make(map[int]int, len(alive))
	for uid, count := range alive {
		if uid > 0 && count > 0 {
			cloned[uid] = count
		}
	}
	return cloned
}
