package control

import (
	"sort"
	"time"
)

func projectWebDevices(projection Projection, releases ...ReleaseSet) []Device {
	byID := map[string]Device{}
	for _, member := range projection.Config.Members {
		device := Device{ID: member.NodeID, Name: member.NodeID, Roles: []string{"control"}, Authorized: true, Availability: "unknown", PolicyIDs: []string{}, DistributionURLs: []string{}, Dependencies: []string{}, Presence: "unknown", RuntimeState: "unknown"}
		if identity, found := controlOnlyIdentity(projection, member.NodeID); found {
			device.Name, device.Platform = identity.Name, identity.Platform
			device.Enrollment, device.EnrollmentID = "completed", identity.TransactionID
			if join, found := memberBindingFor(projection, member.NodeID); found {
				device.Dependencies = []string{join.BindingMaterialID}
			}
		}
		byID[member.NodeID] = device
	}
	for _, authorization := range projection.DeviceAuthorizations {
		device := byID[authorization.ID]
		device.ID, device.Name, device.Platform = authorization.ID, authorization.Name, authorization.Platform
		device.WireGuardPublicKey = authorization.WireGuardPublicKey
		device.Roles = append(device.Roles, authorization.Responsibilities...)
		sort.Strings(device.Roles)
		device.Authorized, device.Availability, device.Enrollment = true, "unknown", "completed"
		device.EnrollmentID = authorization.TransactionID
		device.PolicyIDs = append([]string{}, authorization.PolicyIDs...)
		device.DistributionURLs = append([]string{}, authorization.DistributionURLs...)
		device.DNSServers = append([]string{}, authorization.DNSServers...)
		device.Presence, device.RuntimeState = "unknown", "unknown"
		byID[device.ID] = device
	}
	for _, invite := range projection.Invites {
		device, found := byID[invite.DeviceID]
		if !found {
			device = Device{ID: invite.DeviceID, Name: invite.Name, Roles: append([]string{}, invite.Responsibilities...), Availability: "unknown", PolicyIDs: append([]string{}, invite.PolicyIDs...), DistributionURLs: []string{}, Dependencies: []string{}, Presence: "unknown", RuntimeState: "unknown"}
		}
		if device.Enrollment == "completed" {
			continue
		}
		state, _ := projection.CurrentTarget("invite", invite.ID)
		device.EnrollmentID = invite.ID
		device.Enrollment = "open"
		for _, binding := range projection.Bindings {
			if binding.TransactionID == invite.ID {
				device.Enrollment = "bound"
				device.Platform = binding.Platform
			}
		}
		if state.Deleted {
			device.Enrollment = "terminated"
		}
		if state.Conflicted {
			device.Enrollment = "conflicted"
		}
		byID[device.ID] = device
	}
	for _, target := range projection.Targets {
		if target.TargetKind != "device" {
			continue
		}
		device, found := byID[target.TargetID]
		if !found {
			device = Device{ID: target.TargetID, Name: target.TargetID, Roles: []string{}, Availability: "unknown", PolicyIDs: []string{}, DistributionURLs: []string{}, Presence: "unknown", RuntimeState: "unknown"}
		}
		device.Dependencies = append([]string{}, target.MaterialIDs...)
		device.Conflicted, device.Deleted = target.Conflicted, target.Deleted
		if target.Conflicted || target.Deleted {
			device.Authorized = false
			device.Availability = "unknown"
			device.Enrollment = "revoked"
			if target.Conflicted {
				device.Enrollment = "conflicted"
			} else if value := target.DeviceForReview; value != nil {
				// These remain explicitly revoked public settings. An Invite's
				// original values must not replace later reviewed configuration.
				device.Name = value.Name
				device.WireGuardPublicKey = value.WireGuardPublicKey
				device.Roles = append([]string{}, value.Responsibilities...)
				for _, member := range projection.Config.Members {
					if member.NodeID == device.ID {
						device.Roles = append(device.Roles, "control")
					}
				}
				sort.Strings(device.Roles)
				device.PolicyIDs = append([]string{}, value.PolicyIDs...)
				device.DistributionURLs = append([]string{}, value.DistributionURLs...)
				device.DNSServers = append([]string{}, value.DNSServers...)
			}
		}
		if identity, currentControl := controlOnlyIdentity(projection, device.ID); currentControl && target.Deleted && !target.Conflicted {
			// The revoked ordinary value is only available in DeviceForReview.
			// Membership continues to authorize this identity and its control role.
			device.Authorized, device.Deleted, device.Enrollment = true, false, "completed"
			device.Name, device.Platform, device.EnrollmentID = identity.Name, identity.Platform, identity.TransactionID
			device.Roles, device.PolicyIDs = []string{"control"}, []string{}
			device.DistributionURLs, device.DNSServers = []string{}, []string{}
		}
		byID[device.ID] = device
	}
	devices := make([]Device, 0, len(byID))
	for _, device := range byID {
		if device.Authorized {
			device.DomainName = projection.NodeDNSName(device.ID)
			device.Name = projection.confirmedNodeLabel(device.ID, device.Name)
		}
		device.ExpectedComponents, device.ExpectedReferences = []ComponentReadback{}, []ExpectedComponent{}
		if device.Authorized && device.Platform != "" {
			for _, value := range projection.NetworkIntent.ExpectedComponents {
				if value.NodeID == device.ID {
					device.ExpectedReferences = append(device.ExpectedReferences, value)
				}
			}
			components, err := deviceExpectedComponents(projection, device.ID, releases)
			if err != nil {
				device.ComponentError = err.Error()
			} else {
				device.ExpectedComponents = components
			}
		}
		devices = append(devices, device)
	}
	sort.Slice(devices, func(i, j int) bool { return devices[i].ID < devices[j].ID })
	return devices
}

func projectWebPaths(projection Projection, releases ...ReleaseSet) []Path {
	return projectWebPathsUsing(projection, func(id string) (DeviceView, error) {
		return ProjectDeviceView(projection, id, releases...)
	})
}

func projectWebPathsUsing(projection Projection, viewFor func(string) (DeviceView, error), reports ...DeviceReport) []Path {
	reportByDevice := make(map[string]DeviceReport, len(reports))
	for _, report := range reports {
		reportByDevice[report.DeviceID] = report
	}
	paths := []Path{}
	for _, device := range projection.DeviceAuthorizations {
		report, reported := reportByDevice[device.ID]
		if !reported {
			continue
		}
		view, err := viewFor(device.ID)
		if err != nil {
			continue
		}
		selected := report.SelectedPolicyIDs(view)
		if len(selected) == 0 {
			continue
		}
		execution, err := ProjectDeviceCandidates(view, selected)
		if err != nil {
			continue
		}
		// Keep resource observations bound to the candidate's own admission
		// probe, even when another Policy uses the same receiver resource.
		firstHopProbes, _ := CandidateFirstHopProbes(execution)
		for _, candidate := range execution.Routes {
			var firstResource TransportResource
			for _, resource := range view.Resources {
				if resource.ID == candidate.FirstResourceID {
					firstResource = resource
					break
				}
			}
			dialPort := firstResource.PeerDialPort(view.DeviceID)
			targets := []string{}
			for _, set := range execution.BusinessProbeTargets {
				if set.ServiceID == candidate.ServiceID {
					targets = append(targets, set.Targets...)
				}
			}
			chain, linkIDs, estimateErr := CandidateTopologyEstimate(execution, candidate)
			if estimateErr != nil {
				continue
			}
			paths = append(paths, Path{PathBasis: "topology", CandidateID: candidate.ID, Device: device.ID, Scope: candidate.Scope,
				ServiceID: candidate.ServiceID, PolicyID: candidate.PolicyID, SpecDigest: candidate.SpecDigest, FirstResourceID: candidate.FirstResourceID,
				FirstTransport: firstResource.Kind, FirstDialPort: dialPort, FirstProbeSpecDigest: firstHopProbes[candidate.ID].SpecDigest,
				LinkIDs: linkIDs, Targets: targets,
				FinalExit: candidate.FinalExit, Chain: chain, Availability: "unknown"})
		}
	}
	sort.Slice(paths, func(i, j int) bool {
		left, right := paths[i], paths[j]
		return left.Device+"\x00"+left.Scope+"\x00"+left.CandidateID < right.Device+"\x00"+right.Scope+"\x00"+right.CandidateID
	})
	return paths
}

func projectWebLinks(projection Projection) []Link {
	resources := map[string]TransportResource{}
	devices := make(map[string]DeviceAuthorization, len(projection.DeviceAuthorizations))
	for _, device := range projection.DeviceAuthorizations {
		devices[device.ID] = device
	}
	for _, resource := range projection.NetworkIntent.Resources {
		resources[resource.ID] = scopedTransportPeerPorts(resource, devices, "")
	}
	result := []Link{}
	links, err := DerivedNetworkLinks(projection)
	if err != nil {
		return []Link{}
	}
	specs, err := projectionLinkSpecs(projection)
	if err != nil {
		return []Link{}
	}
	for _, link := range links {
		source, receiver := devices[link.FromNodeID], devices[link.ToNodeID]
		if !containsString(source.Responsibilities, "forward") ||
			!containsString(receiver.Responsibilities, "forward") && !containsString(receiver.Responsibilities, "internet_egress") {
			continue
		}
		_, to, _, err := linkResources(link, resources)
		if err != nil {
			continue
		}
		spec := specs[link.ID]
		if spec == "" {
			continue
		}
		dialPort := to.PeerDialPort(source.ID)
		result = append(result, Link{ID: link.ID, FromResourceID: link.FromResourceID, ResourceID: link.ResourceID, SpecDigest: spec,
			From: link.FromNodeID, To: link.ToNodeID, Transport: to.Kind, DialPort: dialPort, Authorized: true, Availability: "unknown"})
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result
}

// Runtime comes from current reports; samples come from the shared original
// index. Receipt is not liveness and report omission does not delete a sample.
func projectWebObservations(snapshot *WebSnapshot, reports []DeviceReport, measurements map[string][]WebObservation, now time.Time) {
	for i := range snapshot.NodeServiceRoutes {
		route := &snapshot.NodeServiceRoutes[i]
		if route.GatewayNodeID == route.NodeID {
			continue
		}
		for _, report := range reports {
			freshness, _ := webReportTime(report, now)
			if report.DeviceID != route.GatewayNodeID || freshness != "current" || report.Runtime.State != "running" ||
				report.Runtime.AppliedViewDigest != report.ViewDigest || report.Runtime.NodeServiceChannels == nil {
				continue
			}
			route.Channel = "unavailable"
			for _, channel := range *report.Runtime.NodeServiceChannels {
				if channel.NodeID == route.NodeID {
					route.Channel, route.Transport = "available", channel.Transport
					break
				}
			}
			break
		}
	}
	for index := range snapshot.Devices {
		device := &snapshot.Devices[index]
		for _, report := range reports {
			if report.DeviceID != device.ID {
				continue
			}
			at := time.UnixMilli(report.ReportedAt)
			device.LastReportAt = at.UTC().Format(time.RFC3339Nano)
			device.Presence = "unknown"
			device.ViewDigest = report.ViewDigest
			freshness, until := webReportTime(report, now)
			device.RuntimeState = "unknown"
			if freshness == "current" {
				device.RuntimeState = report.Runtime.State
			}
			runtime := report.Runtime
			device.Evidence = &DeviceEvidence{Freshness: freshness, CurrentUntil: until, ReportedAt: device.LastReportAt, ReportSequence: report.ReportSequence, ViewDigest: report.ViewDigest, NetworkGeneration: report.NetworkGeneration, Selections: append([]ReportSelection{}, report.Selections...), Runtime: &runtime, Components: append([]ComponentReadback{}, report.Components...)}
			device.Evidence.Measurements = append([]WebObservation{}, measurements[device.ID]...)
			if freshness == "current" {
				device.Evidence.Multipath = report.Multipath
			}
			device.Evidence.PolicyID = report.PolicyID
			device.Evidence.LANPolicyIDs = report.LANPolicyIDs
			device.Evidence.ServicePolicyIDs, device.Evidence.EnabledInternetServiceIDs = report.ServicePolicyIDs, report.EnabledInternetServiceIDs
			if report.LocalNetworks != nil {
				device.Evidence.LocalNetworks = new(append([]LocalNetworkPrefix{}, (*report.LocalNetworks)...))
			}
			// A device may have different results for different services. Do not fold
			// one success or failure into a global device business-health assertion.
			for pathIndex := range snapshot.Paths {
				path := &snapshot.Paths[pathIndex]
				if path.Device != device.ID {
					continue
				}
				for _, selection := range report.Selections {
					if path.ServiceID == selection.ServiceID && path.CandidateID == selection.CandidateID && selection.PolicyID == path.PolicyID && report.SelectedPolicy(selection.ServiceID) == path.PolicyID && report.Runtime.State == "running" && report.Runtime.AppliedViewDigest == report.ViewDigest {
						path.Selected = true
					}
				}
				path.Availability, path.CurrentUntil = "unknown", 0
				if report.SelectedPolicy(path.ServiceID) == path.PolicyID {
					path.Availability, path.CurrentUntil = webPathAvailability(*path, device.Evidence.Measurements, now)
				}
			}
			for linkIndex := range snapshot.Links {
				link := &snapshot.Links[linkIndex]
				if link.From != device.ID {
					continue
				}
				for _, sample := range device.Evidence.Measurements {
					if sample.Level == "link" && sample.LinkID == link.ID && sample.ResourceID == link.ResourceID &&
						sample.SpecDigest == link.SpecDigest && sample.CurrentUntil > now.UnixMilli() &&
						(sample.Result == "available" || sample.Result == "unavailable") {
						link.Availability, link.CurrentUntil = sample.Result, sample.CurrentUntil
						link.ObservedAt = sample.ObservedAt
						if sample.Result == "available" {
							link.RoundTripMS = sample.RoundTripMS
						}
					}
				}
			}
		}
	}
}

func projectWebNodeServiceRoutes(projection Projection) []WebNodeServiceRoute {
	seen := map[string]bool{}
	var result []WebNodeServiceRoute
	for _, service := range projection.NetworkIntent.Services {
		if service.NodeService == nil || seen[service.NodeService.NodeID] {
			continue
		}
		route, found := projection.nodeServiceRoute(service.NodeService.NodeID)
		if !found {
			continue
		}
		seen[route.NodeID] = true
		channel := "unknown"
		if route.GatewayNodeID == route.NodeID {
			channel = "local"
		}
		result = append(result, WebNodeServiceRoute{NodeServiceRoute: route, Channel: channel})
	}
	sort.Slice(result, func(i, j int) bool { return result[i].NodeID < result[j].NodeID })
	return result
}

func projectWebLastReportTimes(snapshot *WebSnapshot, reports []DeviceReport, projection Projection) {
	for _, report := range reports {
		authorization, found := identityFor(projection, report.DeviceID)
		if !found || report.NetworkID != projection.NetworkID || report.Verify(authorization.DevicePublicKey) != nil {
			continue
		}
		for index := range snapshot.Devices {
			device := &snapshot.Devices[index]
			if device.ID == report.DeviceID {
				device.LastReportAt = time.UnixMilli(report.ReportedAt).UTC().Format(time.RFC3339Nano)
			}
		}
	}
}
