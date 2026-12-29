package node

import (
	"time"

	"github.com/Designdocs/N2X/api/panel"
	"github.com/Designdocs/N2X/common/task"
	vCore "github.com/Designdocs/N2X/core"
	"github.com/Designdocs/N2X/limiter"
	log "github.com/sirupsen/logrus"
)

func (c *Controller) startTasks(node *panel.NodeInfo) {
	c.syncCertRenewal(node)
	c.startDynamicSpeedTasks()
	// fetch node info task
	c.nodeInfoMonitorPeriodic = &task.Task{
		Interval: node.PullInterval,
		Execute:  c.nodeInfoMonitor,
	}
	// fetch user list task
	c.userReportPeriodic = &task.Task{
		Interval: node.PushInterval,
		Execute:  c.reportUserTrafficTask,
	}
	log.WithField("tag", c.tag).Info("Start monitor node status")
	// delay to start nodeInfoMonitor
	_ = c.nodeInfoMonitorPeriodic.Start(false)
	log.WithField("tag", c.tag).Info("Start report node status")
	_ = c.userReportPeriodic.Start(false)
	// periodic node load report for X-Board /UniProxy/status endpoint
	statusInterval := node.PushInterval
	if statusInterval < time.Minute {
		statusInterval = time.Minute
	}
	c.nodeStatusReportPeriodic = &task.Task{
		Interval: statusInterval,
		Execute:  c.reportNodeStatusTask,
	}
	log.WithField("tag", c.tag).Info("Start report node load status")
	_ = c.nodeStatusReportPeriodic.Start(true)
	// periodic rich metrics report — feeds the admin "节点状态" popup with
	// uptime/goroutines/users/speeds. Reuses the load interval so both
	// reports stay in sync and respect the operator-tunable cadence.
	c.nodeMetricsReportPeriodic = &task.Task{
		Interval: statusInterval,
		Execute:  c.reportNodeMetricsTask,
	}
	log.WithField("tag", c.tag).Info("Start report node metrics")
	_ = c.nodeMetricsReportPeriodic.Start(true)
	// Host pressure feeds the ArtX auto flow-control ceiling. It runs on its
	// own cadence rather than on the report path so the blocking CPU probe
	// is never stacked onto a panel round trip.
	c.startArtXPressureSampler(node)
	if node.DynamicSpeedLimit == nil && c.LimitConfig.EnableDynamicSpeedLimit && c.LimitConfig.DynamicSpeedLimitConfig != nil {
		interval := time.Duration(c.LimitConfig.DynamicSpeedLimitConfig.Periodic) * time.Second
		if interval <= 0 {
			interval = time.Minute
		}
		c.traffic = make(map[string]int64)
		c.dynamicSpeedLimitPeriodic = &task.Task{
			Interval: interval,
			Execute:  c.SpeedChecker,
		}
		log.Printf("[%s: %d] Start dynamic speed limit", c.apiClient.NodeType, c.apiClient.NodeId)
		_ = c.dynamicSpeedLimitPeriodic.Start(false)
	}
}

func (c *Controller) syncCertRenewal(node *panel.NodeInfo) {
	cfg := c.localCertConfig()
	enabled := cfg != nil && (cfg.CertMode == "dns" || cfg.CertMode == "http") &&
		(node.Security == panel.Tls || c.managesSnellWebsiteCert(node))
	if !enabled {
		if c.renewCertPeriodic != nil {
			c.renewCertPeriodic.Close()
			c.renewCertPeriodic = nil
		}
		return
	}
	if c.renewCertPeriodic != nil {
		return
	}
	renew := &task.Task{Interval: 24 * time.Hour}
	renew.Execute = func() error {
		c.monitorMu.Lock()
		defer c.monitorMu.Unlock()
		if c.closed.Load() || c.renewCertPeriodic != renew {
			return nil
		}
		return c.renewCertTask(cfg)
	}
	c.renewCertPeriodic = renew
	_ = renew.Start(true)
}

// abortReload gives up on the current reload without taking the process
// down with it.
//
// Two things used to go wrong here. The DelNode and AddNode failures were
// logged at Panic level, and nothing in N2X recovers, so one node failing to
// rebind its listener killed the whole process — every other node on the same
// machine, plus the panel WebSocket session, went with it. And every early
// return in this block happens *after* DelNode, i.e. with the node already
// unbound, while GetNodeInfo has already stored the new body hash; the next
// poll would therefore see "nothing changed" and never rebuild the node,
// leaving it silently dark until an operator restarted N2X.
//
// So: log it, drop the cached hash so the next tick re-pulls and retries the
// whole reload, and return nil to keep the periodic task alive.
func (c *Controller) abortReload(reason string, cause error) error {
	log.WithFields(log.Fields{
		"tag": c.tag,
		"err": cause,
	}).Errorf("%s, node left unbound; retrying on the next pull", reason)
	c.apiClient.InvalidateNodeInfoCache()
	return nil
}

func (c *Controller) nodeInfoMonitor() (err error) {
	c.monitorMu.Lock()
	defer c.monitorMu.Unlock()
	if c.closed.Load() {
		return nil
	}
	// get node info
	newN, err := c.apiClient.GetNodeInfo()
	if err == nil {
		if c.apiClient.Domains.HasQuery() && c.domainAnswerRunning.CompareAndSwap(false, true) {
			c.domainAnswerDone.Add(1)
			go func() {
				defer c.domainAnswerDone.Done()
				defer c.domainAnswerRunning.Store(false)
				if e := c.apiClient.AnswerDomainQuery(); e != nil {
					log.WithError(e).Warn("Answer domain query")
				}
			}()
		}
	}
	if err == nil && newN != nil {
		_, err = newN.LocalCertConfig(c.Options)
	}
	var website *snellWebsiteChange
	if err == nil && newN != nil {
		if c.reservePublicWebPort(newN) {
			defer func() { c.syncPublicWebsite(c.info) }()
		}
		website, err = c.prepareSnellWebsite(newN)
		defer website.discard()
		if err != nil {
			c.apiClient.InvalidateNodeInfoCache()
		}
	}
	if err != nil {
		log.WithFields(log.Fields{
			"tag": c.tag,
			"err": err,
		}).Error("Get node info failed")
		// Keep the active listener, but still apply changes to its user roster.
		newN = nil
	}
	// Adopt common policy before fetching users/alive: a failed roster request
	// must not consume a config hash and silently lose an operator's disable.
	if newN != nil {
		if err := c.configureDynamicSpeed(newN); err != nil {
			c.apiClient.InvalidateNodeInfoCache()
			return nil
		}
		if website == nil && runtimePolicyOnlyChange(c.info, newN) {
			c.applyDeviceLimitPolicy(c.limiter, newN)
			c.info = newN
			newN = nil
		}
	}
	if newN != nil {
		// A failed roster or device-state pull can leave this parsed config pending.
		defer func(pending *panel.NodeInfo) {
			if c.info != pending {
				c.apiClient.InvalidateNodeInfoCache()
			}
		}(newN)
	}
	// get user info
	newU, err := c.apiClient.GetUserList()
	if err != nil {
		log.WithFields(log.Fields{
			"tag": c.tag,
			"err": err,
		}).Error("Get user list failed")
		return nil
	}
	rosterApplied := newU == nil
	defer func() {
		if !rosterApplied {
			c.apiClient.InvalidateUserListCache()
		}
	}()
	// get user alive
	newA, err := c.apiClient.GetUserAlive()
	if err != nil {
		log.WithFields(log.Fields{
			"tag": c.tag,
			"err": err,
		}).Error("Get alive list failed")
		return nil
	}
	if newN != nil && website == nil && artXFlowControlOnlyChange(c.info, newN) && c.retierArtXFlowControl(newN) {
		// The ArtX flow-control tier is the only thing that moved and the
		// running inbound has taken it in place. Adopt the new body and
		// fall through to the user diff below, so an operator changing a
		// tier no longer costs the node its listener and every session on
		// it.
		c.info = newN
		newN = nil
	}
	if newN != nil && website == nil && deviceLimitOnlyChange(c.info, newN) {
		// Only the device-limit policy moved (typically a relay exit that
		// re-resolved). The limiter takes it in place; a reload would drop
		// every session on the node for nothing.
		c.info = newN
		c.applyDeviceLimitInPlace(newN)
		newN = nil
	}
	if newN != nil {
		c.info = newN
		// nodeInfo changed
		if newU != nil {
			c.userList = newU
		}
		c.traffic = make(map[string]int64)
		// Remove old node
		log.WithField("tag", c.tag).Info("Node changed, reload")
		err = c.server.DelNode(c.tag)
		if err != nil {
			return c.abortReload("Delete node failed", err)
		}

		// Update limiter
		c.limiterRef.Store(nil)
		c.limiter.StopDynamicSampling()
		oldTag := c.tag
		if len(c.Options.Name) == 0 {
			c.tag = c.buildNodeTag(newN)
		}
		limiter.DeleteLimiter(oldTag)
		// The rate table is keyed by tag, so a renamed node has to release
		// its old slice before publishing under the new one.
		c.clearArtXUserRatesForTag(oldTag)
		c.limiter = limiter.AddLimiter(c.tag, &c.LimitConfig, c.userList, newA)
		if err := c.configureDynamicSpeed(newN); err != nil {
			return c.abortReload("Dynamic speed policy failed", err)
		}
		c.limiterRef.Store(c.limiter)
		c.applyDeviceLimitPolicy(c.limiter, newN)
		// update alive list
		if newA != nil {
			c.setAliveMap(newA)
		}
		// Update rule
		err = c.limiter.UpdateRule(&newN.Rules)
		if err != nil {
			return c.abortReload("Update Rule failed", err)
		}

		// check cert
		if newN.Security == panel.Tls {
			err = c.requestCert(newN)
			if err != nil {
				return c.abortReload("Request cert failed", err)
			}
		}
		c.prepareHTTPSRedirect(newN)
		// add new node
		err = c.server.AddNode(c.tag, newN, c.Options)
		if err != nil {
			return c.abortReload("Add node failed", err)
		}
		_, err = c.server.AddUsers(&vCore.AddUsersParams{
			Tag:      c.tag,
			Users:    c.userList,
			NodeInfo: newN,
		})
		if err != nil {
			return c.abortReload("Add users failed", err)
		}
		website.apply(c)
		c.syncCertRenewal(newN)
		c.refreshHTTPSRedirect(newN)
		c.syncPublicWebsite(newN)
		c.publishArtXUserRates()
		// The replacement node may have switched into or out of native
		// ArtX wire, so the sampler is rebuilt rather than left running.
		c.stopArtXPressureSampler()
		c.startArtXPressureSampler(newN)
		// Check interval
		if c.nodeInfoMonitorPeriodic.Interval != newN.PullInterval &&
			newN.PullInterval != 0 {
			c.nodeInfoMonitorPeriodic.Interval = newN.PullInterval
			c.nodeInfoMonitorPeriodic.Close()
			_ = c.nodeInfoMonitorPeriodic.Start(false)
		}
		if c.userReportPeriodic.Interval != newN.PushInterval &&
			newN.PushInterval != 0 {
			c.userReportPeriodic.Interval = newN.PushInterval
			c.userReportPeriodic.Close()
			_ = c.userReportPeriodic.Start(false)
		}
		log.WithField("tag", c.tag).Infof("Added %d new users", len(c.userList))
		c.limiter.AcknowledgeDynamicExemptions(c.apiClient.UserExemptionsRevision())
		rosterApplied = true
		// exit
		return nil
	}
	// update alive list
	if newA != nil {
		c.setAliveMap(newA)
	}
	// node no changed, check users
	if newU == nil {
		return nil
	}
	changes := compareUserList(c.userList, newU)
	if len(changes.deleted) > 0 {
		// have deleted users
		err = c.server.DelUsers(changes.deleted, c.tag, c.info)
		if err != nil {
			log.WithFields(log.Fields{
				"tag": c.tag,
				"err": err,
			}).Error("Delete users failed")
			return nil
		}
	}
	if len(changes.added) > 0 {
		// have added users
		_, err = c.server.AddUsers(&vCore.AddUsersParams{
			Tag:      c.tag,
			NodeInfo: c.info,
			Users:    changes.added,
		})
		if err != nil {
			log.WithFields(log.Fields{
				"tag": c.tag,
				"err": err,
			}).Error("Add users failed")
			return nil
		}
	}
	if len(changes.limiterAdded) > 0 || len(changes.limiterDeleted) > 0 {
		// update Limiter
		c.limiter.UpdateUser(c.tag, changes.limiterAdded, changes.limiterDeleted)
		// clear traffic record
		if c.LimitConfig.EnableDynamicSpeedLimit {
			for i := range changes.deleted {
				delete(c.traffic, changes.deleted[i].Uuid)
			}
		}
	}
	c.userList = newU
	c.limiter.AcknowledgeDynamicExemptions(c.apiClient.UserExemptionsRevision())
	rosterApplied = true
	// Republish unconditionally: a plan-rate edit changes no membership, so
	// it shows up as an empty change set that still has to reach the core.
	c.publishArtXUserRates()
	if len(changes.added)+len(changes.deleted)+len(changes.limiterAdded)+len(changes.limiterDeleted) != 0 {
		log.WithField("tag", c.tag).
			Infof("%d user deleted, %d user added, %d limiter updated",
				len(changes.deleted),
				len(changes.added),
				len(changes.limiterAdded))
	}
	return nil
}

func (c *Controller) SpeedChecker() error {
	c.monitorMu.Lock()
	defer c.monitorMu.Unlock()
	if c.closed.Load() || c.info.DynamicSpeedLimit != nil {
		return nil
	}
	if c.LimitConfig.DynamicSpeedLimitConfig == nil {
		return nil
	}
	for u, t := range c.traffic {
		if t >= c.LimitConfig.DynamicSpeedLimitConfig.Traffic {
			err := c.limiter.UpdateDynamicSpeedLimit(c.tag, u,
				c.LimitConfig.DynamicSpeedLimitConfig.SpeedLimit,
				time.Now().Add(time.Duration(c.LimitConfig.DynamicSpeedLimitConfig.ExpireTime)*time.Minute))
			if err != nil {
				log.WithField("err", err).Error("Update dynamic speed limit failed")
			}
			delete(c.traffic, u)
		}
	}
	return nil
}
