package httpapi

import (
	"context"
	"errors"
	"net/http"

	"github.com/ozerozdas/bastion/internal/connections"
	"github.com/ozerozdas/bastion/internal/epss"
	"github.com/ozerozdas/bastion/internal/fixplan"
	"github.com/ozerozdas/bastion/internal/httpapi/gen"
	"github.com/ozerozdas/bastion/internal/reports"
)

// The handlers in this file stay thin (PROJECT_SPEC.md §9.2): decode, call the
// reports service, map domain errors to problem+json. Aggregation and filter
// validation live in the service.

// reportsUnavailable is the detail for endpoints that need the service but were
// built without one.
const reportsUnavailable = "reports are not configured; start bastion with its database"

// reportAssetID reads the optional asset_id of a /api/reports/* query. The
// spec's minimum is 1, but the generated binder only parses the number, and
// the service would read a zero as "the whole fleet"; reject anything below 1.
func reportAssetID(id *gen.AssetIDQuery) (int64, bool) {
	if id == nil {
		return 0, true
	}
	if *id < 1 {
		return 0, false
	}
	return *id, true
}

// ListFindings implements gen.StrictServerInterface. The single view pages in
// SQL; the grouped view folds the whole filtered list in reports and then cuts
// the page, because a group spans projects.
func (s *Server) ListFindings(ctx context.Context, request gen.ListFindingsRequestObject) (gen.ListFindingsResponseObject, error) {
	if s.reports == nil {
		return gen.ListFindings500ApplicationProblemPlusJSONResponse{
			Body: newProblem(http.StatusInternalServerError, "Internal Server Error", reportsUnavailable),
		}, nil
	}

	filter := reports.Filter{}
	if request.Params.AssetId != nil {
		filter.AssetID = *request.Params.AssetId
	}
	if request.Params.Severity != nil {
		filter.Severity = string(*request.Params.Severity)
	}
	if request.Params.Type != nil {
		filter.Type = string(*request.Params.Type)
	}
	if request.Params.Fix != nil {
		filter.Fix = string(*request.Params.Fix)
	}
	if request.Params.Dependency != nil {
		filter.Dependency = string(*request.Params.Dependency)
	}
	filter.HideTests = request.Params.HideTests != nil && *request.Params.HideTests
	filter.HideMaintenance = request.Params.HideMaintenance != nil && *request.Params.HideMaintenance
	if request.Params.DecidedBy != nil {
		filter.DecidedBy = string(*request.Params.DecidedBy)
	}
	if request.Params.Status != nil {
		filter.Status = string(*request.Params.Status)
	}
	if request.Params.Q != nil {
		filter.Query = *request.Params.Q
	}

	view := gen.FindingsListViewQuerySingle
	if request.Params.View != nil {
		view = gen.FindingsListViewQuery(*request.Params.View)
	}
	limit := reports.DefaultFindingLimit
	if request.Params.Limit != nil {
		limit = int(*request.Params.Limit)
	}
	offset := 0
	if request.Params.Offset != nil {
		offset = int(*request.Params.Offset)
	}
	page := reports.Page{Limit: limit, Offset: offset}
	by := reports.Sort{}
	if request.Params.Sort != nil {
		by.Column = string(*request.Params.Sort)
	}
	if request.Params.Order != nil {
		by.Order = string(*request.Params.Order)
	}

	out := gen.FindingList{
		Findings:      make([]gen.Finding, 0),
		Groups:        make([]gen.FindingGroup, 0),
		Limit:         limit,
		Offset:        offset,
		Total:         0,
		TotalFindings: 0,
	}

	switch view {
	case gen.FindingsListViewQueryGrouped:
		grouped, err := s.reports.GroupedFindings(ctx, filter, page, by)
		if err != nil {
			return listFindingsProblem(s, err)
		}
		out.Groups = make([]gen.FindingGroup, 0, len(grouped.Groups))
		for _, group := range grouped.Groups {
			out.Groups = append(out.Groups, findingGroupResponse(group))
		}
		out.Total = grouped.Total
		out.TotalFindings = grouped.TotalFindings
	default:
		list, total, err := s.reports.FindingsPage(ctx, filter, page, by)
		if err != nil {
			return listFindingsProblem(s, err)
		}
		out.Findings = make([]gen.Finding, 0, len(list))
		for _, finding := range list {
			out.Findings = append(out.Findings, findingResponse(finding))
		}
		out.Total = total
		out.TotalFindings = total
	}

	return gen.ListFindings200JSONResponse(out), nil
}

// listFindingsProblem maps a reports error onto the list's problem responses.
func listFindingsProblem(s *Server, err error) (gen.ListFindingsResponseObject, error) {
	if errors.Is(err, reports.ErrInvalid) {
		return gen.ListFindings400ApplicationProblemPlusJSONResponse(
			newProblem(http.StatusBadRequest, "Bad Request", err.Error()),
		), nil
	}
	s.log.Error("list findings", "error", err)
	return gen.ListFindings500ApplicationProblemPlusJSONResponse{
		Body: newProblem(http.StatusInternalServerError, "Internal Server Error",
			"could not read the findings; see the server log"),
	}, nil
}

// findingGroupResponse maps one folded group onto the generated type.
func findingGroupResponse(group reports.FindingGroup) gen.FindingGroup {
	out := gen.FindingGroup{
		Key:           group.Key,
		Title:         group.Title,
		Type:          gen.FindingType(group.Type),
		Severity:      gen.Severity(group.Severity),
		AssetIds:      group.AssetIDs,
		ProjectCount:  group.ProjectCount,
		Packages:      group.Packages,
		FixedVersions: group.FixedVersions,
		Findings:      make([]gen.Finding, 0, len(group.Findings)),
	}
	if group.RuleID != "" {
		ruleID := group.RuleID
		out.RuleId = &ruleID
	}
	if group.FixedVersion != "" {
		fixedVersion := group.FixedVersion
		out.FixedVersion = &fixedVersion
	}
	for _, finding := range group.Findings {
		out.Findings = append(out.Findings, findingResponse(finding))
	}
	return out
}

// GetAssetFixPlan implements gen.StrictServerInterface.
func (s *Server) GetAssetFixPlan(ctx context.Context, request gen.GetAssetFixPlanRequestObject) (gen.GetAssetFixPlanResponseObject, error) {
	if s.reports == nil {
		return gen.GetAssetFixPlan500ApplicationProblemPlusJSONResponse{
			Body: newProblem(http.StatusInternalServerError, "Internal Server Error", reportsUnavailable),
		}, nil
	}

	plan, err := s.reports.FixPlan(ctx, int64(request.Id))
	if err != nil {
		switch {
		case errors.Is(err, reports.ErrInvalid):
			return gen.GetAssetFixPlan400ApplicationProblemPlusJSONResponse(
				newProblem(http.StatusBadRequest, "Bad Request", err.Error()),
			), nil
		case errors.Is(err, reports.ErrNotFound):
			return gen.GetAssetFixPlan404ApplicationProblemPlusJSONResponse(
				newProblem(http.StatusNotFound, "Not Found", err.Error()),
			), nil
		}
		s.log.Error("fix plan", "asset", request.Id, "error", err)
		return gen.GetAssetFixPlan500ApplicationProblemPlusJSONResponse{
			Body: newProblem(http.StatusInternalServerError, "Internal Server Error",
				"could not read the fix plan; see the server log"),
		}, nil
	}
	return gen.GetAssetFixPlan200JSONResponse(fixPlanResponse(plan)), nil
}

// OpenFixPlanPullRequest implements gen.StrictServerInterface. The UI only
// offers the action for a repository asset with a GitHub connection, but the
// endpoint enforces that itself: it recomputes the plan, refuses a target it
// did not produce, and writes nothing unless the request confirmed it.
func (s *Server) OpenFixPlanPullRequest(ctx context.Context, request gen.OpenFixPlanPullRequestRequestObject) (gen.OpenFixPlanPullRequestResponseObject, error) {
	if s.reports == nil {
		return gen.OpenFixPlanPullRequest500ApplicationProblemPlusJSONResponse{
			Body: newProblem(http.StatusInternalServerError, "Internal Server Error", reportsUnavailable),
		}, nil
	}
	if request.Body == nil {
		return gen.OpenFixPlanPullRequest400ApplicationProblemPlusJSONResponse(
			newProblem(http.StatusBadRequest, "Bad Request", "the request body is required"),
		), nil
	}

	result, err := s.reports.OpenFixPlanPullRequest(ctx, int64(request.Id), reports.PullRequestInput{
		Ecosystem: string(request.Body.Ecosystem),
		Package:   request.Body.Package,
		Target:    request.Body.Target,
		Confirm:   request.Body.Confirm,
	})
	if err != nil {
		return openPullRequestProblem(s, err)
	}
	return gen.OpenFixPlanPullRequest201JSONResponse(gen.FixPlanPullRequestResult{
		Url:      result.URL,
		Number:   result.Number,
		Branch:   result.Branch,
		Manifest: result.Manifest,
	}), nil
}

// openPullRequestProblem maps the service's errors onto the endpoint's problem
// responses. A branch conflict carries the existing pull request's URL as an
// RFC 9457 extension member.
func openPullRequestProblem(s *Server, err error) (gen.OpenFixPlanPullRequestResponseObject, error) {
	var conflict *reports.PullRequestConflict
	switch {
	case errors.As(err, &conflict):
		problem := newProblem(http.StatusConflict, "Conflict", conflict.Error())
		if conflict.URL != "" {
			problem.PrUrl = &conflict.URL
		}
		return gen.OpenFixPlanPullRequest409ApplicationProblemPlusJSONResponse(problem), nil
	case errors.Is(err, reports.ErrInvalid), errors.Is(err, reports.ErrPullRequestStep):
		return gen.OpenFixPlanPullRequest400ApplicationProblemPlusJSONResponse(
			newProblem(http.StatusBadRequest, "Bad Request", err.Error()),
		), nil
	case errors.Is(err, reports.ErrNotFound):
		return gen.OpenFixPlanPullRequest404ApplicationProblemPlusJSONResponse(
			newProblem(http.StatusNotFound, "Not Found", err.Error()),
		), nil
	case errors.Is(err, reports.ErrPullRequestUnsupported), errors.Is(err, reports.ErrTransitiveDependency):
		return gen.OpenFixPlanPullRequest422ApplicationProblemPlusJSONResponse(
			newProblem(http.StatusUnprocessableEntity, "Unprocessable Content", err.Error()),
		), nil
	case errors.Is(err, connections.ErrUpstream):
		s.log.Warn("open fix plan pull request: GitHub call failed", "error", err)
		return gen.OpenFixPlanPullRequest502ApplicationProblemPlusJSONResponse(
			newProblem(http.StatusBadGateway, "Bad Gateway", connections.Hint(err)),
		), nil
	case errors.Is(err, reports.ErrPullRequestUnavailable):
		return gen.OpenFixPlanPullRequest500ApplicationProblemPlusJSONResponse{
			Body: newProblem(http.StatusInternalServerError, "Internal Server Error", err.Error()),
		}, nil
	}
	s.log.Error("open fix plan pull request", "error", err)
	return gen.OpenFixPlanPullRequest500ApplicationProblemPlusJSONResponse{
		Body: newProblem(http.StatusInternalServerError, "Internal Server Error",
			"could not open the pull request; see the server log"),
	}, nil
}

// VerifyFixPlanPullRequest implements gen.StrictServerInterface (#207). It only
// queues the branch scan; the outcome appears on the step's verification in
// GET /api/assets/{id}/fix-plan. The service recomputes the plan, refuses a
// target it did not produce, and reads the recorded pull request itself, so no
// client-supplied branch or commit is ever used.
func (s *Server) VerifyFixPlanPullRequest(ctx context.Context, request gen.VerifyFixPlanPullRequestRequestObject) (gen.VerifyFixPlanPullRequestResponseObject, error) {
	if s.reports == nil {
		return gen.VerifyFixPlanPullRequest500ApplicationProblemPlusJSONResponse{
			Body: newProblem(http.StatusInternalServerError, "Internal Server Error", reportsUnavailable),
		}, nil
	}
	if request.Body == nil {
		return gen.VerifyFixPlanPullRequest400ApplicationProblemPlusJSONResponse(
			newProblem(http.StatusBadRequest, "Bad Request", "the request body is required"),
		), nil
	}

	verification, err := s.reports.OpenFixPlanVerification(ctx, int64(request.Id), reports.VerificationInput{
		Ecosystem: request.Body.Ecosystem,
		Package:   request.Body.Package,
		Target:    request.Body.Target,
	})
	if err != nil {
		return verifyFixPlanProblem(s, err)
	}
	return gen.VerifyFixPlanPullRequest202JSONResponse(*fixPlanVerificationResponse(&verification)), nil
}

// verifyFixPlanProblem maps the service's verification errors onto the
// endpoint's problem responses.
func verifyFixPlanProblem(s *Server, err error) (gen.VerifyFixPlanPullRequestResponseObject, error) {
	switch {
	case errors.Is(err, reports.ErrInvalid), errors.Is(err, reports.ErrPullRequestStep):
		return gen.VerifyFixPlanPullRequest400ApplicationProblemPlusJSONResponse(
			newProblem(http.StatusBadRequest, "Bad Request", err.Error()),
		), nil
	case errors.Is(err, reports.ErrNotFound):
		return gen.VerifyFixPlanPullRequest404ApplicationProblemPlusJSONResponse(
			newProblem(http.StatusNotFound, "Not Found", err.Error()),
		), nil
	case errors.Is(err, reports.ErrVerificationNoPullRequest), errors.Is(err, reports.ErrConflict):
		return gen.VerifyFixPlanPullRequest409ApplicationProblemPlusJSONResponse(
			newProblem(http.StatusConflict, "Conflict", err.Error()),
		), nil
	case errors.Is(err, reports.ErrPullRequestUnsupported):
		return gen.VerifyFixPlanPullRequest422ApplicationProblemPlusJSONResponse(
			newProblem(http.StatusUnprocessableEntity, "Unprocessable Content", err.Error()),
		), nil
	case errors.Is(err, connections.ErrUpstream):
		s.log.Warn("verify fix plan pull request: GitHub call failed", "error", err)
		return gen.VerifyFixPlanPullRequest502ApplicationProblemPlusJSONResponse(
			newProblem(http.StatusBadGateway, "Bad Gateway", connections.Hint(err)),
		), nil
	case errors.Is(err, reports.ErrVerificationUnavailable):
		return gen.VerifyFixPlanPullRequest503ApplicationProblemPlusJSONResponse(
			newProblem(http.StatusServiceUnavailable, "Service Unavailable", err.Error()),
		), nil
	}
	s.log.Error("verify fix plan pull request", "error", err)
	return gen.VerifyFixPlanPullRequest500ApplicationProblemPlusJSONResponse{
		Body: newProblem(http.StatusInternalServerError, "Internal Server Error",
			"could not verify the fix plan pull request; see the server log"),
	}, nil
}

// GetDashboard implements gen.StrictServerInterface.
func (s *Server) GetDashboard(ctx context.Context, _ gen.GetDashboardRequestObject) (gen.GetDashboardResponseObject, error) {
	if s.reports == nil {
		return gen.GetDashboard500ApplicationProblemPlusJSONResponse{
			Body: newProblem(http.StatusInternalServerError, "Internal Server Error", reportsUnavailable),
		}, nil
	}

	dashboard, err := s.reports.Dashboard(ctx)
	if err != nil {
		s.log.Error("dashboard", "error", err)
		return gen.GetDashboard500ApplicationProblemPlusJSONResponse{
			Body: newProblem(http.StatusInternalServerError, "Internal Server Error",
				"could not read the dashboard; see the server log"),
		}, nil
	}
	return gen.GetDashboard200JSONResponse(dashboardResponse(dashboard)), nil
}

// GetOwaspTop10 implements gen.StrictServerInterface.
func (s *Server) GetOwaspTop10(ctx context.Context, request gen.GetOwaspTop10RequestObject) (gen.GetOwaspTop10ResponseObject, error) {
	if s.reports == nil {
		return gen.GetOwaspTop10500ApplicationProblemPlusJSONResponse{
			Body: newProblem(http.StatusInternalServerError, "Internal Server Error", reportsUnavailable),
		}, nil
	}

	assetID, ok := reportAssetID(request.Params.AssetId)
	if !ok {
		return gen.GetOwaspTop10400ApplicationProblemPlusJSONResponse(
			newProblem(http.StatusBadRequest, "Bad Request", "asset_id must be a positive integer"),
		), nil
	}
	categories, err := s.reports.OWASPTop10(ctx, assetID)
	if err != nil {
		if errors.Is(err, reports.ErrInvalid) {
			return gen.GetOwaspTop10400ApplicationProblemPlusJSONResponse(
				newProblem(http.StatusBadRequest, "Bad Request", err.Error()),
			), nil
		}
		s.log.Error("owasp top 10", "asset", assetID, "error", err)
		return gen.GetOwaspTop10500ApplicationProblemPlusJSONResponse{
			Body: newProblem(http.StatusInternalServerError, "Internal Server Error",
				"could not read the OWASP Top 10 report; see the server log"),
		}, nil
	}

	out := gen.OWASPTop10{Categories: make([]gen.OWASPCategory, 0, len(categories))}
	for _, category := range categories {
		out.Categories = append(out.Categories, gen.OWASPCategory{
			Id:        category.ID,
			Title:     category.Title,
			Count:     category.Count,
			Findings:  findingResponses(category.Findings),
			Truncated: category.Truncated,
		})
	}
	return gen.GetOwaspTop10200JSONResponse(out), nil
}

// GetCVEInsights implements gen.StrictServerInterface.
func (s *Server) GetCVEInsights(ctx context.Context, request gen.GetCVEInsightsRequestObject) (gen.GetCVEInsightsResponseObject, error) {
	if s.reports == nil {
		return gen.GetCVEInsights500ApplicationProblemPlusJSONResponse{
			Body: newProblem(http.StatusInternalServerError, "Internal Server Error", reportsUnavailable),
		}, nil
	}

	assetID, ok := reportAssetID(request.Params.AssetId)
	if !ok {
		return gen.GetCVEInsights400ApplicationProblemPlusJSONResponse(
			newProblem(http.StatusBadRequest, "Bad Request", "asset_id must be a positive integer"),
		), nil
	}
	insights, err := s.reports.CVEInsights(ctx, request.Params.Cve, assetID)
	if err != nil {
		if errors.Is(err, reports.ErrInvalid) {
			return gen.GetCVEInsights400ApplicationProblemPlusJSONResponse(
				newProblem(http.StatusBadRequest, "Bad Request", err.Error()),
			), nil
		}
		s.log.Error("cve insights", "cve", request.Params.Cve, "error", err)
		return gen.GetCVEInsights500ApplicationProblemPlusJSONResponse{
			Body: newProblem(http.StatusInternalServerError, "Internal Server Error",
				"could not read the CVE insights; see the server log"),
		}, nil
	}

	out := gen.CVEInsights{
		Cve:    insights.CVE,
		Assets: make([]gen.CVEInsightAsset, 0, len(insights.Assets)),
	}
	if insights.EPSS != nil {
		out.Epss = &gen.EPSSScore{
			Score:      insights.EPSS.Score,
			Percentile: insights.EPSS.Percentile,
		}
	}
	for _, asset := range insights.Assets {
		item := gen.CVEInsightAsset{
			AssetId:        asset.AssetID,
			DisplayName:    asset.DisplayName,
			Kind:           gen.AssetKind(asset.Kind),
			Severity:       gen.Severity(asset.Severity),
			PackageName:    stringPointer(asset.PackageName),
			PackageVersion: stringPointer(asset.PackageVersion),
			FixedVersion:   stringPointer(asset.FixedVersion),
		}
		if asset.FirstSeen != nil {
			firstSeen := *asset.FirstSeen
			item.FirstSeen = &firstSeen
		}
		out.Assets = append(out.Assets, item)
	}
	return gen.GetCVEInsights200JSONResponse(out), nil
}

// GetReportTrend implements gen.StrictServerInterface.
func (s *Server) GetReportTrend(ctx context.Context, request gen.GetReportTrendRequestObject) (gen.GetReportTrendResponseObject, error) {
	if s.reports == nil {
		return gen.GetReportTrend500ApplicationProblemPlusJSONResponse{
			Body: newProblem(http.StatusInternalServerError, "Internal Server Error", reportsUnavailable),
		}, nil
	}

	assetID, ok := reportAssetID(request.Params.AssetId)
	if !ok {
		return gen.GetReportTrend400ApplicationProblemPlusJSONResponse(
			newProblem(http.StatusBadRequest, "Bad Request", "asset_id must be a positive integer"),
		), nil
	}
	days := reports.DefaultTrendDays
	if request.Params.Days != nil {
		days = *request.Params.Days
	}
	series, err := s.reports.Trend(ctx, assetID, days)
	if err != nil {
		if errors.Is(err, reports.ErrInvalid) {
			return gen.GetReportTrend400ApplicationProblemPlusJSONResponse(
				newProblem(http.StatusBadRequest, "Bad Request", err.Error()),
			), nil
		}
		s.log.Error("report trend", "asset", assetID, "error", err)
		return gen.GetReportTrend500ApplicationProblemPlusJSONResponse{
			Body: newProblem(http.StatusInternalServerError, "Internal Server Error",
				"could not read the trend; see the server log"),
		}, nil
	}

	out := gen.ReportTrend{Series: make([]gen.ReportTrendSeries, 0, len(series))}
	for _, item := range series {
		points := make([]gen.ReportTrendPoint, 0, len(item.Points))
		for _, point := range item.Points {
			points = append(points, gen.ReportTrendPoint{
				Date:     point.Date,
				Critical: point.Critical,
				High:     point.High,
				Medium:   point.Medium,
				Low:      point.Low,
				Unknown:  point.Unknown,
			})
		}
		out.Series = append(out.Series, gen.ReportTrendSeries{
			AssetId:     item.AssetID,
			DisplayName: item.DisplayName,
			Points:      points,
		})
	}
	return gen.GetReportTrend200JSONResponse(out), nil
}

// GetReportRuntimes implements gen.StrictServerInterface.
func (s *Server) GetReportRuntimes(ctx context.Context, request gen.GetReportRuntimesRequestObject) (gen.GetReportRuntimesResponseObject, error) {
	if s.reports == nil {
		return gen.GetReportRuntimes500ApplicationProblemPlusJSONResponse{
			Body: newProblem(http.StatusInternalServerError, "Internal Server Error", reportsUnavailable),
		}, nil
	}

	assetID, ok := reportAssetID(request.Params.AssetId)
	if !ok {
		return gen.GetReportRuntimes400ApplicationProblemPlusJSONResponse(
			newProblem(http.StatusBadRequest, "Bad Request", "asset_id must be a positive integer"),
		), nil
	}
	runtimes, err := s.reports.Runtimes(ctx, assetID)
	if err != nil {
		if errors.Is(err, reports.ErrInvalid) {
			return gen.GetReportRuntimes400ApplicationProblemPlusJSONResponse(
				newProblem(http.StatusBadRequest, "Bad Request", err.Error()),
			), nil
		}
		s.log.Error("report runtimes", "asset", assetID, "error", err)
		return gen.GetReportRuntimes500ApplicationProblemPlusJSONResponse{
			Body: newProblem(http.StatusInternalServerError, "Internal Server Error",
				"could not read the runtimes; see the server log"),
		}, nil
	}

	out := gen.RuntimesReport{Runtimes: make([]gen.RuntimeEntry, 0, len(runtimes))}
	for _, runtime := range runtimes {
		assets := make([]gen.RuntimeAsset, 0, len(runtime.Assets))
		for _, asset := range runtime.Assets {
			assets = append(assets, gen.RuntimeAsset{
				AssetId:     asset.AssetID,
				DisplayName: asset.DisplayName,
			})
		}
		out.Runtimes = append(out.Runtimes, gen.RuntimeEntry{
			Name:         runtime.Name,
			Ecosystem:    runtime.Ecosystem,
			Version:      runtime.Version,
			EolDate:      stringPointer(runtime.EOLDate),
			FixedVersion: stringPointer(runtime.FixedVersion),
			Assets:       assets,
		})
	}
	return gen.GetReportRuntimes200JSONResponse(out), nil
}

// GetReportMalware implements gen.StrictServerInterface.
func (s *Server) GetReportMalware(ctx context.Context, request gen.GetReportMalwareRequestObject) (gen.GetReportMalwareResponseObject, error) {
	if s.reports == nil {
		return gen.GetReportMalware500ApplicationProblemPlusJSONResponse{
			Body: newProblem(http.StatusInternalServerError, "Internal Server Error", reportsUnavailable),
		}, nil
	}

	assetID, ok := reportAssetID(request.Params.AssetId)
	if !ok {
		return gen.GetReportMalware400ApplicationProblemPlusJSONResponse(
			newProblem(http.StatusBadRequest, "Bad Request", "asset_id must be a positive integer"),
		), nil
	}
	list, err := s.reports.Malware(ctx, assetID)
	if err != nil {
		if errors.Is(err, reports.ErrInvalid) {
			return gen.GetReportMalware400ApplicationProblemPlusJSONResponse(
				newProblem(http.StatusBadRequest, "Bad Request", err.Error()),
			), nil
		}
		s.log.Error("report malware", "asset", assetID, "error", err)
		return gen.GetReportMalware500ApplicationProblemPlusJSONResponse{
			Body: newProblem(http.StatusInternalServerError, "Internal Server Error",
				"could not read the malware findings; see the server log"),
		}, nil
	}
	return gen.GetReportMalware200JSONResponse(gen.MalwareReport{
		Findings: findingResponses(list),
	}), nil
}

// findingResponse maps a domain finding onto the API shape. An unset optional
// string becomes an absent JSON field rather than "".
func findingResponse(finding reports.Finding) gen.Finding {
	out := gen.Finding{
		Id:              finding.ID,
		AssetId:         finding.AssetID,
		ScanId:          finding.ScanID,
		Fingerprint:     finding.Fingerprint,
		Type:            gen.FindingType(finding.Type),
		Severity:        gen.Severity(finding.Severity),
		Title:           finding.Title,
		RuleId:          stringPointer(finding.RuleID),
		PackageName:     stringPointer(finding.PackageName),
		PackageVersion:  stringPointer(finding.PackageVersion),
		FixedVersion:    stringPointer(finding.FixedVersion),
		Ecosystem:       stringPointer(finding.Ecosystem),
		Location:        stringPointer(finding.Location),
		Occurrences:     finding.Occurrences,
		Scanner:         finding.Scanner,
		Scanners:        finding.Scanners,
		Cwe:             finding.CWE,
		RulePack:        stringPointer(finding.RulePack),
		Status:          gen.FindingStatus(finding.Status),
		State:           findingStatePointer(finding.State),
		Reason:          stringPointer(finding.Reason),
		DecidedBy:       findingDeciderPointer(finding.DecidedBy),
		RuleRef:         ruleRefPointer(finding.RuleRef),
		ExpiresAt:       stringPointer(finding.ExpiresAt),
		FirstSeenScanId: finding.FirstSeenScanID,
		Description:     stringPointer(finding.Description),
		References:      finding.References,
	}
	if finding.Expired {
		expired := true
		out.Expired = &expired
	}
	if finding.EPSS != nil {
		out.Epss = &gen.EPSSScore{
			Score:      finding.EPSS.Score,
			Percentile: finding.EPSS.Percentile,
		}
	}
	if finding.Reachability != "" {
		reachability := gen.Reachability(finding.Reachability)
		out.Reachability = &reachability
	}
	if finding.LicencePolicy != "" {
		action := gen.LicencePolicyAction(finding.LicencePolicy)
		out.LicencePolicy = &action
	}
	if out.References == nil {
		out.References = []string{}
	}
	if out.Scanners == nil {
		out.Scanners = []string{}
	}
	if out.Cwe == nil {
		out.Cwe = []string{}
	}
	return out
}

// fixPlanResponse maps a domain fix plan onto the API shape. Both lists are
// always JSON arrays, never null.
func fixPlanResponse(plan fixplan.Plan) gen.FixPlan {
	steps := make([]gen.FixPlanStep, 0, len(plan.Steps))
	for _, step := range plan.Steps {
		installed := step.InstalledVersions
		if installed == nil {
			installed = []string{}
		}
		ids := step.FindingIDs
		if ids == nil {
			ids = []int64{}
		}
		out := gen.FixPlanStep{
			Ecosystem:         step.Ecosystem,
			Package:           step.Package,
			InstalledVersions: installed,
			TargetVersion:     step.TargetVersion,
			Approximate:       step.Approximate,
			FindingCount:      step.FindingCount,
			SeverityCounts:    fixPlanSeverityTotals(step.SeverityCounts),
			FindingIds:        ids,
			MaxEpss:           epssScorePointer(step.MaxEPSS),
			Score:             step.Score,
			Factors:           fixPlanFactors(step.Factors),
		}
		if step.PullRequest != nil {
			out.PullRequest = &gen.FixPlanPullRequest{
				Number: step.PullRequest.Number,
				Url:    step.PullRequest.URL,
				State:  gen.FixPlanPullRequestState(step.PullRequest.State),
			}
		}
		out.Verification = fixPlanVerificationResponse(step.Verification)
		steps = append(steps, out)
	}

	noFix := make([]gen.FixPlanNoFix, 0, len(plan.NoFix))
	for _, group := range plan.NoFix {
		ids := group.FindingIDs
		if ids == nil {
			ids = []int64{}
		}
		noFix = append(noFix, gen.FixPlanNoFix{
			Ecosystem:      group.Ecosystem,
			Package:        group.Package,
			FindingCount:   group.FindingCount,
			SeverityCounts: fixPlanSeverityTotals(group.SeverityCounts),
			FindingIds:     ids,
		})
	}

	return gen.FixPlan{Steps: steps, NoFix: noFix}
}

// fixPlanVerificationResponse maps a step's recorded verification onto the API
// shape. Nil stays absent, which is what a step that was never verified
// reports. The introduced ids are always an array, never null.
func fixPlanVerificationResponse(verification *fixplan.Verification) *gen.FixPlanVerification {
	if verification == nil {
		return nil
	}
	ids := verification.IntroducedFindingIDs
	if ids == nil {
		ids = []int64{}
	}
	return &gen.FixPlanVerification{
		Status:               gen.ScanStatus(verification.Status),
		ScanId:               verification.ScanID,
		BaseScanId:           verification.BaseScanID,
		Partial:              verification.Partial,
		HeadSha:              verification.HeadSHA,
		Promised:             verification.Promised,
		Closed:               verification.Closed,
		Introduced:           verification.Introduced,
		IntroducedFindingIds: ids,
	}
}

// epssScorePointer maps an optional domain score onto the API shape. Nil stays
// absent, which is what a finding without a score (feed off or CVE unscored)
// reports.
func epssScorePointer(score *epss.Score) *gen.EPSSScore {
	if score == nil {
		return nil
	}
	return &gen.EPSSScore{Score: score.Score, Percentile: score.Percentile}
}

// fixPlanSeverityTotals maps one step's severity counts onto the API shape.
func fixPlanSeverityTotals(counts fixplan.SeverityCounts) gen.SeverityTotals {
	return gen.SeverityTotals{
		Critical: counts.Critical,
		High:     counts.High,
		Medium:   counts.Medium,
		Low:      counts.Low,
		Unknown:  counts.Unknown,
	}
}

// fixPlanFactors maps a step's score factors onto the API shape. The list is
// always an array, never null.
func fixPlanFactors(factors []fixplan.Factor) []gen.FixPlanFactor {
	out := make([]gen.FixPlanFactor, 0, len(factors))
	for _, factor := range factors {
		out = append(out, gen.FixPlanFactor{
			Name:   gen.FixPlanFactorName(factor.Name),
			Value:  factor.Value,
			Detail: factor.Detail,
		})
	}
	return out
}

// scanDiffResponse maps a domain diff onto the API shape. Each group is always
// a JSON array; against_scan_id is absent when there was nothing to compare
// with.
func scanDiffResponse(diff reports.ScanDiff) gen.ScanDiff {
	return gen.ScanDiff{
		ScanId:        diff.ScanID,
		AgainstScanId: diff.AgainstScanID,
		New:           findingResponses(diff.New),
		Fixed:         findingResponses(diff.Fixed),
		Persisting:    findingResponses(diff.Persisting),
		Counts: gen.ScanDiffCounts{
			New:        severityTotalsResponse(diff.Counts.New),
			Fixed:      severityTotalsResponse(diff.Counts.Fixed),
			Persisting: severityTotalsResponse(diff.Counts.Persisting),
		},
	}
}

// findingResponses maps a group of findings, keeping [] rather than null for an
// empty group.
func findingResponses(list []reports.Finding) []gen.Finding {
	out := make([]gen.Finding, 0, len(list))
	for _, finding := range list {
		out = append(out, findingResponse(finding))
	}
	return out
}

// severityTotalsResponse maps one severity count set onto the API shape.
func severityTotalsResponse(totals reports.SeverityTotals) gen.SeverityTotals {
	return gen.SeverityTotals{
		Critical: totals.Critical,
		High:     totals.High,
		Medium:   totals.Medium,
		Low:      totals.Low,
		Unknown:  totals.Unknown,
	}
}

// dashboardResponse maps the aggregates onto the API shape.
func dashboardResponse(dashboard reports.Dashboard) gen.Dashboard {
	out := gen.Dashboard{
		TotalsBySeverity: gen.SeverityTotals{
			Critical: dashboard.TotalsBySeverity.Critical,
			High:     dashboard.TotalsBySeverity.High,
			Medium:   dashboard.TotalsBySeverity.Medium,
			Low:      dashboard.TotalsBySeverity.Low,
			Unknown:  dashboard.TotalsBySeverity.Unknown,
		},
		TotalsByType: gen.TypeTotals{
			Vulnerability: dashboard.TotalsByType.Vulnerability,
			Secret:        dashboard.TotalsByType.Secret,
			Outdated:      dashboard.TotalsByType.Outdated,
			Misconfig:     dashboard.TotalsByType.Misconfig,
			License:       dashboard.TotalsByType.License,
			Malware:       dashboard.TotalsByType.Malware,
			Sast:          dashboard.TotalsByType.SAST,
		},
		TopAssets: make([]gen.AssetRisk, 0, len(dashboard.TopAssets)),
		Trend:     make([]gen.AssetTrend, 0, len(dashboard.Trend)),
		LastScans: make([]gen.LastScan, 0, len(dashboard.LastScans)),
	}

	for _, asset := range dashboard.TopAssets {
		out.TopAssets = append(out.TopAssets, gen.AssetRisk{
			AssetId:     asset.AssetID,
			DisplayName: asset.DisplayName,
			Kind:        gen.AssetKind(asset.Kind),
			Score:       asset.Score,
			Critical:    asset.Critical,
			High:        asset.High,
			Medium:      asset.Medium,
			Low:         asset.Low,
		})
	}

	for _, trend := range dashboard.Trend {
		item := gen.AssetTrend{AssetId: trend.AssetID, Scans: make([]gen.TrendScan, 0, len(trend.Scans))}
		for _, scan := range trend.Scans {
			item.Scans = append(item.Scans, gen.TrendScan{
				ScanId:           scan.ScanID,
				FinishedAt:       scan.FinishedAt,
				CriticalHighOpen: scan.CriticalHighOpen,
			})
		}
		out.Trend = append(out.Trend, item)
	}

	for _, scan := range dashboard.LastScans {
		out.LastScans = append(out.LastScans, gen.LastScan{
			AssetId:     scan.AssetID,
			DisplayName: scan.DisplayName,
			ScanId:      scan.ScanID,
			Status:      gen.ScanStatus(scan.Status),
			FinishedAt:  scan.FinishedAt,
		})
	}

	return out
}

// stringPointer returns nil for an empty value, so the field is omitted.
func stringPointer(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

// findingStatePointer maps an optional decision state onto the enum.
func findingStatePointer(state string) *gen.FindingState {
	if state == "" {
		return nil
	}
	mapped := gen.FindingState(state)
	return &mapped
}

// ruleRefPointer omits rule_ref from a finding no rule closed.
func ruleRefPointer(id int64) *int64 {
	if id == 0 {
		return nil
	}
	return &id
}

// findingDeciderPointer omits decided_by from a finding without a decision.
func findingDeciderPointer(decidedBy string) *gen.FindingDecider {
	if decidedBy == "" {
		return nil
	}
	value := gen.FindingDecider(decidedBy)
	return &value
}
