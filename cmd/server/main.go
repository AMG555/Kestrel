package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"kestrel/internal/app"
	"kestrel/internal/atomicfile"
	"kestrel/internal/authorization"
	"kestrel/internal/clierr"
	"kestrel/internal/config"
	"kestrel/internal/configschema"
	"kestrel/internal/database"
	"kestrel/internal/decay"
	"kestrel/internal/demo"
	"kestrel/internal/demoguard"
	"kestrel/internal/diff"
	"kestrel/internal/doctor"
	"kestrel/internal/eval"
	"kestrel/internal/evidence"
	"kestrel/internal/findings"
	"kestrel/internal/fpshare"
	"kestrel/internal/hardened"
	"kestrel/internal/importer"
	"kestrel/internal/initcmd"
	"kestrel/internal/logger"
	"kestrel/internal/loopguard"
	"kestrel/internal/modeltier"
	"kestrel/internal/netpace"
	"kestrel/internal/oob"
	"kestrel/internal/pathguard"
	"kestrel/internal/pdfreport"
	"kestrel/internal/preflight"
	"kestrel/internal/pricing"
	"kestrel/internal/processguard"
	"kestrel/internal/provenance"
	"kestrel/internal/publication"
	"kestrel/internal/report"
	"kestrel/internal/reportcheckpoint"
	"kestrel/internal/scanmode"
	"kestrel/internal/security"
	"kestrel/internal/siemexport"
	"kestrel/internal/termout"
	"kestrel/internal/testcoverage"
	"kestrel/internal/toolguard"
	"kestrel/internal/toolsandbox"
	"kestrel/internal/triage"
	"kestrel/internal/verify"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"go.uber.org/zap"
	"golang.org/x/term"
)

func main() {
	// The tool sandbox helper re-executes this binary to confine a single tool
	// subprocess (see internal/toolsandbox). It must run before any
	// configuration, logging or server start-up, so it is handled first and
	// exits without touching anything else.
	if len(os.Args) > 1 && os.Args[1] == toolsandbox.HelperCommand {
		os.Exit(toolsandbox.RunHelper(os.Args[2:]))
	}
	isDoctorSubcommand := false
	isDemoSubcommand := false
	isEvalSubcommand := false
	isPreflightSubcommand := false
	isAuditCheckpointSubcommand := false
	isAuditVerifySubcommand := false
	isReplaySubcommand := false
	isImportSubcommand := false
	isInitSubcommand := false
	isExportReportSubcommand := false
	isExportPDFSubcommand := false
	isExportSarifSubcommand := false
	isExportJSONSubcommand := false
	isExportCEFSubcommand := false
	isExportSTIXSubcommand := false
	isExportBundleSubcommand := false
	isExportFPShareSubcommand := false
	isStageSubcommand := false
	var stageArgFiles []string
	isDiffSubcommand := false
	isDiffScopeSubcommand := false
	isSASTSubcommand := false
	isFindingStatusSubcommand := false
	isVerifySubcommand := false
	isMCPSubcommand := false
	isCostSubcommand := false
	isAuthorizeSubcommand := false
	isAuthSubcommand := false
	isConfirmSubcommand := false
	isDedupeSubcommand := false
	isPlaybookSubcommand := false
	isThreatModelSubcommand := false
	isCompanySubcommand := false
	isEvidenceSubcommand := false
	isNotifySubcommand := false
	isAgentGraphSubcommand := false
	isSteerSubcommand := false
	isConfigSubcommand := false
	isRunsSubcommand := false
	isScanModeSubcommand := false
	isBenchSubcommand := false
	isOOBSubcommand := false
	isForgeSubcommand := false
	isSkillsSubcommand := false
	isLabsSubcommand := false
	isTUICommand := false
	isTrafficSubcommand := false
	isWordlistsSubcommand := false
	isTaskTemplateSubcommand := false
	isToolchainSubcommand := false
	var mcpActionArg string
	var skillsActionArg string
	var skillsArgNames []string
	var wordlistsActionArg string
	var wordlistsNameArg string
	var taskTemplateActionArg string
	var taskTemplateArgs []string
	var toolchainActionArg string
	var toolchainArgs []string
	var authorizeActionArg string
	var authActionArg string
	var verifyArgVulnID string
	var evalSuiteArg string
	// Pre-scan for -json-errors so usage errors raised before flag.Parse can be
	// reported in machine-readable form too.
	jsonErrorsEarly := false
	for _, a := range os.Args[1:] {
		if a == "-json-errors" || a == "--json-errors" {
			jsonErrorsEarly = true
		}
	}
	usageFail := func(message string) {
		clierr.Report(os.Stderr, clierr.New(clierr.CodeUsage, message), 2, "", jsonErrorsEarly)
		os.Exit(2)
	}
	var auditArgPath string
	var replayVulnID string
	var importArgFile string
	var initArgName string
	var exportReportArgOut string
	var exportPDFArgOut string
	var exportSarifArgOut string
	var exportJSONArgOut string
	var exportCEFArgOut string
	var exportSTIXArgOut string
	var exportBundleArgOut string
	var exportFPShareArgOut string
	var diffArgBase string
	var diffArgTarget string
	var sastArgPath string
	var findingArgID string
	var findingArgStatus string
	var confirmArgVulnID string
	var playbookActionArg string
	var playbookNameArg string
	var companyActionArg string
	var companyArgs []string
	var threatModelActionArg string
	var threatModelTargetArg string
	var evidenceActionArg string
	var evidenceVulnArg string
	var notifyActionArg string
	var agentGraphActionArg string
	var agentGraphConversationArg string
	var steerActionArg string
	var configActionArg string
	var runsActionArg string
	var scanModeActionArg string
	var benchActionArg string
	var oobActionArg string
	var forgeActionArg string
	var labsActionArg string
	var labsNameArg string
	var trafficActionArg string
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "doctor":
			isDoctorSubcommand = true
			os.Args = append(os.Args[:1], os.Args[2:]...)
		case "preflight":
			isPreflightSubcommand = true
			os.Args = append(os.Args[:1], os.Args[2:]...)
		case "demo":
			isDemoSubcommand = true
			os.Args = append(os.Args[:1], os.Args[2:]...)
		case "cost":
			isCostSubcommand = true
			os.Args = append(os.Args[:1], os.Args[2:]...)
		case "authorize":
			isAuthorizeSubcommand = true
			if len(os.Args) > 2 && !strings.HasPrefix(os.Args[2], "-") {
				authorizeActionArg = strings.ToLower(strings.TrimSpace(os.Args[2]))
				os.Args = append(os.Args[:1], os.Args[3:]...)
			} else {
				os.Args = append(os.Args[:1], os.Args[2:]...)
			}
		case "auth":
			isAuthSubcommand = true
			if len(os.Args) > 2 && !strings.HasPrefix(os.Args[2], "-") {
				authActionArg = strings.ToLower(strings.TrimSpace(os.Args[2]))
				os.Args = append(os.Args[:1], os.Args[3:]...)
			} else {
				os.Args = append(os.Args[:1], os.Args[2:]...)
			}
		case "eval":
			isEvalSubcommand = true
			if len(os.Args) > 2 && !strings.HasPrefix(os.Args[2], "-") {
				evalSuiteArg = strings.ToLower(strings.TrimSpace(os.Args[2]))
				os.Args = append(os.Args[:1], os.Args[3:]...)
			} else {
				os.Args = append(os.Args[:1], os.Args[2:]...)
			}
		case "init":
			isInitSubcommand = true
			if len(os.Args) > 2 && !strings.HasPrefix(os.Args[2], "-") {
				initArgName = os.Args[2]
				os.Args = append(os.Args[:1], os.Args[3:]...)
			} else {
				os.Args = append(os.Args[:1], os.Args[2:]...)
			}
		case "mcp":
			isMCPSubcommand = true
			if len(os.Args) > 2 && !strings.HasPrefix(os.Args[2], "-") {
				mcpActionArg = strings.ToLower(strings.TrimSpace(os.Args[2]))
				os.Args = append(os.Args[:1], os.Args[3:]...)
			} else {
				os.Args = append(os.Args[:1], os.Args[2:]...)
			}
		case "skills":
			// `skills <list|print|install> [pack...] [flags]`: collect the action
			// and the leading positional pack names before flag.Parse.
			isSkillsSubcommand = true
			args := os.Args[2:]
			i := 0
			if i < len(args) && !strings.HasPrefix(args[i], "-") {
				skillsActionArg = strings.ToLower(strings.TrimSpace(args[i]))
				i++
			}
			for i < len(args) && !strings.HasPrefix(args[i], "-") {
				skillsArgNames = append(skillsArgNames, args[i])
				i++
			}
			os.Args = append(os.Args[:1], args[i:]...)
		case "stage":
			// `stage <file>... [flags]`: collect the leading positional files so
			// flags after them are still parsed by flag.Parse.
			isStageSubcommand = true
			args := os.Args[2:]
			i := 0
			for i < len(args) && !strings.HasPrefix(args[i], "-") {
				stageArgFiles = append(stageArgFiles, args[i])
				i++
			}
			os.Args = append(os.Args[:1], args[i:]...)
		case "import":
			isImportSubcommand = true
			if len(os.Args) > 2 && !strings.HasPrefix(os.Args[2], "-") {
				importArgFile = os.Args[2]
				os.Args = append(os.Args[:1], os.Args[3:]...)
			} else if len(os.Args) > 2 {
				os.Args = append(os.Args[:1], os.Args[2:]...)
			}
		case "replay", "retest":
			isReplaySubcommand = true
			if len(os.Args) > 2 && !strings.HasPrefix(os.Args[2], "-") {
				replayVulnID = os.Args[2]
				os.Args = append(os.Args[:1], os.Args[3:]...)
			} else if len(os.Args) > 2 {
				os.Args = append(os.Args[:1], os.Args[2:]...)
			}
		case "export":
			if len(os.Args) > 2 {
				sub := strings.ToLower(strings.TrimSpace(os.Args[2]))
				switch sub {
				case "report":
					isExportReportSubcommand = true
					if len(os.Args) > 3 && !strings.HasPrefix(os.Args[3], "-") {
						exportReportArgOut = os.Args[3]
						os.Args = append(os.Args[:1], os.Args[4:]...)
					} else {
						os.Args = append(os.Args[:1], os.Args[3:]...)
					}
				case "pdf":
					isExportPDFSubcommand = true
					if len(os.Args) > 3 && !strings.HasPrefix(os.Args[3], "-") {
						exportPDFArgOut = os.Args[3]
						os.Args = append(os.Args[:1], os.Args[4:]...)
					} else {
						os.Args = append(os.Args[:1], os.Args[3:]...)
					}
				case "sarif":
					isExportSarifSubcommand = true
					if len(os.Args) > 3 && !strings.HasPrefix(os.Args[3], "-") {
						exportSarifArgOut = os.Args[3]
						os.Args = append(os.Args[:1], os.Args[4:]...)
					} else {
						os.Args = append(os.Args[:1], os.Args[3:]...)
					}
				case "json":
					isExportJSONSubcommand = true
					if len(os.Args) > 3 && !strings.HasPrefix(os.Args[3], "-") {
						exportJSONArgOut = os.Args[3]
						os.Args = append(os.Args[:1], os.Args[4:]...)
					} else {
						os.Args = append(os.Args[:1], os.Args[3:]...)
					}
				case "cef":
					isExportCEFSubcommand = true
					if len(os.Args) > 3 && !strings.HasPrefix(os.Args[3], "-") {
						exportCEFArgOut = os.Args[3]
						os.Args = append(os.Args[:1], os.Args[4:]...)
					} else {
						os.Args = append(os.Args[:1], os.Args[3:]...)
					}
				case "stix":
					isExportSTIXSubcommand = true
					if len(os.Args) > 3 && !strings.HasPrefix(os.Args[3], "-") {
						exportSTIXArgOut = os.Args[3]
						os.Args = append(os.Args[:1], os.Args[4:]...)
					} else {
						os.Args = append(os.Args[:1], os.Args[3:]...)
					}
				case "bundle":
					isExportBundleSubcommand = true
					if len(os.Args) > 3 && !strings.HasPrefix(os.Args[3], "-") {
						exportBundleArgOut = os.Args[3]
						os.Args = append(os.Args[:1], os.Args[4:]...)
					} else {
						os.Args = append(os.Args[:1], os.Args[3:]...)
					}
				case "fpshare":
					isExportFPShareSubcommand = true
					if len(os.Args) > 3 && !strings.HasPrefix(os.Args[3], "-") {
						exportFPShareArgOut = os.Args[3]
						os.Args = append(os.Args[:1], os.Args[4:]...)
					} else {
						os.Args = append(os.Args[:1], os.Args[3:]...)
					}
				default:
					usageFail(fmt.Sprintf("unknown export subcommand %q (supported: report, json, pdf, sarif, cef, stix, bundle, fpshare)", os.Args[2]))
				}
			} else {
				usageFail("export requires a subcommand: report, json, pdf, sarif, cef, stix, bundle, or fpshare (e.g. kestrel export report [out.md])")
			}
		case "audit":
			if len(os.Args) > 2 {
				sub := strings.ToLower(strings.TrimSpace(os.Args[2]))
				switch sub {
				case "checkpoint":
					isAuditCheckpointSubcommand = true
					if len(os.Args) > 3 && !strings.HasPrefix(os.Args[3], "-") {
						auditArgPath = os.Args[3]
						os.Args = append(os.Args[:1], os.Args[4:]...)
					} else {
						os.Args = append(os.Args[:1], os.Args[3:]...)
					}
				case "verify":
					isAuditVerifySubcommand = true
					if len(os.Args) > 3 && !strings.HasPrefix(os.Args[3], "-") {
						auditArgPath = os.Args[3]
						os.Args = append(os.Args[:1], os.Args[4:]...)
					} else {
						os.Args = append(os.Args[:1], os.Args[3:]...)
					}
				default:
					usageFail(fmt.Sprintf("unknown audit subcommand %q (supported: checkpoint, verify)", os.Args[2]))
				}
			} else {
				usageFail("audit requires a subcommand: checkpoint or verify (e.g. kestrel audit checkpoint [file.json])")
			}
		case "diff":
			isDiffSubcommand = true
			switch {
			case len(os.Args) > 3 && !strings.HasPrefix(os.Args[2], "-") && !strings.HasPrefix(os.Args[3], "-"):
				diffArgBase = os.Args[2]
				diffArgTarget = os.Args[3]
				os.Args = append(os.Args[:1], os.Args[4:]...)
			case len(os.Args) > 2 && !strings.HasPrefix(os.Args[2], "-"):
				diffArgBase = os.Args[2]
				os.Args = append(os.Args[:1], os.Args[3:]...)
			default:
				if len(os.Args) > 2 {
					os.Args = append(os.Args[:1], os.Args[2:]...)
				}
			}
		case "diff-scope":
			isDiffScopeSubcommand = true
			os.Args = append(os.Args[:1], os.Args[2:]...)
		case "sast":
			isSASTSubcommand = true
			if len(os.Args) > 2 && (os.Args[2] == "-" || !strings.HasPrefix(os.Args[2], "-")) {
				sastArgPath = os.Args[2]
				os.Args = append(os.Args[:1], os.Args[3:]...)
			} else {
				os.Args = append(os.Args[:1], os.Args[2:]...)
			}
		case "verify":
			isVerifySubcommand = true
			if len(os.Args) > 2 && !strings.HasPrefix(os.Args[2], "-") {
				verifyArgVulnID = os.Args[2]
				os.Args = append(os.Args[:1], os.Args[3:]...)
			} else {
				os.Args = append(os.Args[:1], os.Args[2:]...)
			}
		case "confirm":
			isConfirmSubcommand = true
			if len(os.Args) > 2 && !strings.HasPrefix(os.Args[2], "-") {
				confirmArgVulnID = os.Args[2]
				os.Args = append(os.Args[:1], os.Args[3:]...)
			} else {
				os.Args = append(os.Args[:1], os.Args[2:]...)
			}
		case "dedupe":
			isDedupeSubcommand = true
			os.Args = append(os.Args[:1], os.Args[2:]...)
		case "playbook":
			isPlaybookSubcommand = true
			if len(os.Args) > 2 && !strings.HasPrefix(os.Args[2], "-") {
				playbookActionArg = strings.ToLower(strings.TrimSpace(os.Args[2]))
				if len(os.Args) > 3 && !strings.HasPrefix(os.Args[3], "-") {
					playbookNameArg = os.Args[3]
					os.Args = append(os.Args[:1], os.Args[4:]...)
				} else {
					os.Args = append(os.Args[:1], os.Args[3:]...)
				}
			} else {
				os.Args = append(os.Args[:1], os.Args[2:]...)
			}
		case "evidence":
			isEvidenceSubcommand = true
			if len(os.Args) > 2 && !strings.HasPrefix(os.Args[2], "-") {
				evidenceActionArg = strings.ToLower(strings.TrimSpace(os.Args[2]))
				if len(os.Args) > 3 && !strings.HasPrefix(os.Args[3], "-") {
					evidenceVulnArg = os.Args[3]
					os.Args = append(os.Args[:1], os.Args[4:]...)
				} else {
					os.Args = append(os.Args[:1], os.Args[3:]...)
				}
			} else {
				os.Args = append(os.Args[:1], os.Args[2:]...)
			}
		case "notify":
			isNotifySubcommand = true
			if len(os.Args) > 2 && !strings.HasPrefix(os.Args[2], "-") {
				notifyActionArg = strings.ToLower(strings.TrimSpace(os.Args[2]))
				os.Args = append(os.Args[:1], os.Args[3:]...)
			} else {
				os.Args = append(os.Args[:1], os.Args[2:]...)
			}
		case "company", "companies":
			isCompanySubcommand = true
			args := os.Args[2:]
			i := 0
			if i < len(args) && !strings.HasPrefix(args[i], "-") {
				companyActionArg = strings.ToLower(strings.TrimSpace(args[i]))
				i++
			}
			for i < len(args) && !strings.HasPrefix(args[i], "-") {
				companyArgs = append(companyArgs, args[i])
				i++
			}
			os.Args = append(os.Args[:1], args[i:]...)
		case "threat-model", "threatmodel":
			isThreatModelSubcommand = true
			if len(os.Args) > 2 && !strings.HasPrefix(os.Args[2], "-") {
				threatModelActionArg = strings.ToLower(strings.TrimSpace(os.Args[2]))
				if len(os.Args) > 3 && !strings.HasPrefix(os.Args[3], "-") {
					threatModelTargetArg = os.Args[3]
					os.Args = append(os.Args[:1], os.Args[4:]...)
				} else {
					os.Args = append(os.Args[:1], os.Args[3:]...)
				}
			} else {
				os.Args = append(os.Args[:1], os.Args[2:]...)
			}
		case "agent-graph", "agentgraph":
			isAgentGraphSubcommand = true
			if len(os.Args) > 2 && !strings.HasPrefix(os.Args[2], "-") {
				agentGraphActionArg = strings.ToLower(strings.TrimSpace(os.Args[2]))
				if len(os.Args) > 3 && !strings.HasPrefix(os.Args[3], "-") {
					agentGraphConversationArg = os.Args[3]
					os.Args = append(os.Args[:1], os.Args[4:]...)
				} else {
					os.Args = append(os.Args[:1], os.Args[3:]...)
				}
			} else {
				os.Args = append(os.Args[:1], os.Args[2:]...)
			}
		case "steer":
			isSteerSubcommand = true
			if len(os.Args) > 2 && !strings.HasPrefix(os.Args[2], "-") {
				steerActionArg = strings.ToLower(strings.TrimSpace(os.Args[2]))
				os.Args = append(os.Args[:1], os.Args[3:]...)
			} else {
				os.Args = append(os.Args[:1], os.Args[2:]...)
			}
		case "config":
			isConfigSubcommand = true
			if len(os.Args) > 2 && !strings.HasPrefix(os.Args[2], "-") {
				configActionArg = strings.ToLower(strings.TrimSpace(os.Args[2]))
				os.Args = append(os.Args[:1], os.Args[3:]...)
			} else {
				os.Args = append(os.Args[:1], os.Args[2:]...)
			}
		case "runs", "run-browser":
			isRunsSubcommand = true
			if len(os.Args) > 2 && !strings.HasPrefix(os.Args[2], "-") {
				runsActionArg = strings.ToLower(strings.TrimSpace(os.Args[2]))
				os.Args = append(os.Args[:1], os.Args[3:]...)
			} else {
				os.Args = append(os.Args[:1], os.Args[2:]...)
			}
		case "scan-mode", "scanmode":
			isScanModeSubcommand = true
			if len(os.Args) > 2 && !strings.HasPrefix(os.Args[2], "-") {
				scanModeActionArg = strings.ToLower(strings.TrimSpace(os.Args[2]))
				os.Args = append(os.Args[:1], os.Args[3:]...)
			} else {
				os.Args = append(os.Args[:1], os.Args[2:]...)
			}
		case "bench":
			isBenchSubcommand = true
			if len(os.Args) > 2 && !strings.HasPrefix(os.Args[2], "-") {
				benchActionArg = strings.ToLower(strings.TrimSpace(os.Args[2]))
				os.Args = append(os.Args[:1], os.Args[3:]...)
			} else {
				os.Args = append(os.Args[:1], os.Args[2:]...)
			}
		case "wordlists", "wordlist":
			// `wordlists <list|show|export> [name] [flags]`: collect the action
			// and optional list name before flag.Parse sees the flags.
			isWordlistsSubcommand = true
			args := os.Args[2:]
			i := 0
			if i < len(args) && !strings.HasPrefix(args[i], "-") {
				wordlistsActionArg = strings.ToLower(strings.TrimSpace(args[i]))
				i++
			}
			if i < len(args) && !strings.HasPrefix(args[i], "-") {
				wordlistsNameArg = args[i]
				i++
			}
			os.Args = append(os.Args[:1], args[i:]...)
		case "task-template", "task-templates", "tasktemplate":
			// `task-template <list|show|categories|export|inspect|import>
			// [args...] [flags]`: collect the action and positional arguments
			// before flag.Parse sees the flags.
			isTaskTemplateSubcommand = true
			args := os.Args[2:]
			i := 0
			if i < len(args) && !strings.HasPrefix(args[i], "-") {
				taskTemplateActionArg = strings.ToLower(strings.TrimSpace(args[i]))
				i++
			}
			for i < len(args) && !strings.HasPrefix(args[i], "-") {
				taskTemplateArgs = append(taskTemplateArgs, args[i])
				i++
			}
			os.Args = append(os.Args[:1], args[i:]...)
		case "toolchain", "toolchains":
			// `toolchain <list|check|plan|setup> [args...] [flags]`: collect the
			// action and positional arguments before flag.Parse sees the flags.
			isToolchainSubcommand = true
			args := os.Args[2:]
			i := 0
			if i < len(args) && !strings.HasPrefix(args[i], "-") {
				toolchainActionArg = strings.ToLower(strings.TrimSpace(args[i]))
				i++
			}
			for i < len(args) && !strings.HasPrefix(args[i], "-") {
				toolchainArgs = append(toolchainArgs, args[i])
				i++
			}
			os.Args = append(os.Args[:1], args[i:]...)
		case "traffic":
			isTrafficSubcommand = true
			if len(os.Args) > 2 && !strings.HasPrefix(os.Args[2], "-") {
				trafficActionArg = strings.ToLower(strings.TrimSpace(os.Args[2]))
				os.Args = append(os.Args[:1], os.Args[3:]...)
			} else {
				os.Args = append(os.Args[:1], os.Args[2:]...)
			}
		case "oob", "oast":
			isOOBSubcommand = true
			if len(os.Args) > 2 && !strings.HasPrefix(os.Args[2], "-") {
				oobActionArg = strings.ToLower(strings.TrimSpace(os.Args[2]))
				os.Args = append(os.Args[:1], os.Args[3:]...)
			} else {
				os.Args = append(os.Args[:1], os.Args[2:]...)
			}
		case "forge":
			isForgeSubcommand = true
			if len(os.Args) > 2 && !strings.HasPrefix(os.Args[2], "-") {
				forgeActionArg = strings.ToLower(strings.TrimSpace(os.Args[2]))
				os.Args = append(os.Args[:1], os.Args[3:]...)
			} else {
				os.Args = append(os.Args[:1], os.Args[2:]...)
			}
		case "labs", "lab":
			isLabsSubcommand = true
			if len(os.Args) > 2 && !strings.HasPrefix(os.Args[2], "-") {
				labsActionArg = strings.ToLower(strings.TrimSpace(os.Args[2]))
				if len(os.Args) > 3 && !strings.HasPrefix(os.Args[3], "-") {
					labsNameArg = os.Args[3]
					os.Args = append(os.Args[:1], os.Args[4:]...)
				} else {
					os.Args = append(os.Args[:1], os.Args[3:]...)
				}
			} else {
				os.Args = append(os.Args[:1], os.Args[2:]...)
			}
		case "tui", "menu", "launcher":
			isTUICommand = true
			os.Args = append(os.Args[:1], os.Args[2:]...)
		case "finding", "vuln":
			if len(os.Args) > 2 {
				sub := strings.ToLower(strings.TrimSpace(os.Args[2]))
				if sub == "status" {
					isFindingStatusSubcommand = true
					switch {
					case len(os.Args) > 4 && !strings.HasPrefix(os.Args[3], "-") && !strings.HasPrefix(os.Args[4], "-"):
						findingArgID = os.Args[3]
						findingArgStatus = os.Args[4]
						os.Args = append(os.Args[:1], os.Args[5:]...)
					case len(os.Args) > 3 && !strings.HasPrefix(os.Args[3], "-"):
						findingArgID = os.Args[3]
						os.Args = append(os.Args[:1], os.Args[4:]...)
					default:
						if len(os.Args) > 3 {
							os.Args = append(os.Args[:1], os.Args[3:]...)
						}
					}
				} else {
					usageFail(fmt.Sprintf("unknown finding subcommand %q (supported: status)", os.Args[2]))
				}
			} else {
				usageFail("finding requires a subcommand (e.g. kestrel finding status <vuln-id> <new-status>)")
			}
		}
	}
	var configPath = flag.String("config", "config.yaml", "Path to the configuration file")
	var httpsBootstrap = flag.Bool("https", false, "Enable HTTPS for the main site; uses an in-memory self-signed certificate when no cert/key is configured")
	var httpBootstrap = flag.Bool("http", false, "Force plain HTTP for the main site, overriding TLS settings in the configuration file")
	var resetAdminPassword = flag.Bool("reset-admin-password", false, "Interactively reset the built-in admin password and exit")
	checkIsolation := flag.Bool("check-process-isolation", false, "Probe task containment and cleanup, then exit without starting services")
	var exportSarif = flag.Bool("export-sarif", false, "Export vulnerabilities as OASIS SARIF 2.1.0 to stdout or -sarif-out file and exit")
	var sarifProject = flag.String("sarif-project", "", "Filter vulnerabilities for specific project ID in SARIF export")
	var sarifOut = flag.String("sarif-out", "", "Output destination file path for SARIF export (defaults to stdout)")
	var sarifFailOn = flag.String("sarif-fail-on", "", "CI quality gate: exit with code 2 if any finding severity >= threshold (critical, high, medium, low, info)")
	var sarifSeedFixture = flag.Bool("sarif-seed-fixture", false, "Seed database with a test vulnerability fixture before SARIF export")
	var sarifRequireComplete = flag.Bool("sarif-require-complete", true, "CI gate: exit with code 3 if the assessment is incomplete (findings-free runs are not reported as clean). Set false to always exit 0 when no finding meets the threshold")
	var sarifVerifiedOnly = flag.Bool("sarif-verified-only", false, "CI gate policy \"no exploit, no report\": only findings proven by the non-LLM verification oracle can trip -sarif-fail-on; unproven results are labeled analysisOnly. Requires first running `kestrel verify`")
	var sarifRedactPoC = flag.Bool("sarif-redact-poc", false, "Describe-don't-embed: replace literal PoC evidence/reproduction text in the SARIF with a placeholder and a content digest so a shared log cannot be replayed as an exploit (the finding is still reported)")
	var sarifIgnoreStale = flag.Bool("sarif-ignore-stale", false, "CI gate policy: findings whose evidence is older than the configured staleness threshold (finding_relevance.stale_after_days) are still exported and flagged stale, but do not trip -sarif-fail-on")
	var exportReport = flag.Bool("export-report", false, "Export assessment report as Markdown to stdout or -report-out file and exit")
	var reportProject = flag.String("report-project", "", "Filter findings for specific project ID in Markdown report export")
	var reportOut = flag.String("report-out", "", "Output destination file path for Markdown report export (defaults to stdout)")
	var exportJSON = flag.Bool("export-json", false, "Export the canonical, versioned report JSON (the document every other renderer is derived from) to stdout or -json-out file and exit")
	var jsonProject = flag.String("json-project", "", "Filter findings for specific project ID in canonical report JSON export")
	var jsonOut = flag.String("json-out", "", "Output destination file path for canonical report JSON export (defaults to stdout)")
	var jsonRedactPoC = flag.Bool("json-redact-poc", false, "Describe-don't-embed: replace literal PoC evidence/reproduction text in the canonical report JSON with a placeholder and a content digest so a shared document cannot be replayed as an exploit")
	var projectFlag = flag.String("project", "", "Project ID (export/import filter, or the target workspace for `stage`)")
	var outFlag = flag.String("out", "", "Optional destination output file path for export operations")
	var bundleProject = flag.String("bundle-project", "", "Project ID filter for the evidence bundle (falls back to -project)")
	var bundleScrub = flag.Bool("bundle-scrub", false, "Scrub producer identity (home dir, hostname, working dir) from bundle artifacts before publishing")
	var bundleForce = flag.Bool("bundle-force", false, "Overwrite a divergent existing bundle publication instead of conflict-failing")
	var bundleRedactPoC = flag.Bool("bundle-redact-poc", false, "Describe-don't-embed: redact literal PoC evidence/reproduction text in the bundle's SARIF so a shared deliverable cannot be replayed as an exploit")
	var bundleVerify = flag.Bool("bundle-verify", false, "Verify an existing bundle's manifest and file hashes instead of publishing")
	var bundleAncestor = flag.String("bundle-ancestor", "", "Optional external report-checkpoint JSON to link (on publish) or verify as the ancestor (on -bundle-verify)")
	var fpShareKeyFile = flag.String("fp-share-key-file", "", "File holding the key used to hash titles/targets in the anonymized FP-sharing export (falls back to $KESTREL_FP_SHARE_KEY)")
	var retestVuln = flag.String("retest-vuln", "", "Vulnerability ID to automatically retest using PoC verification (exit 0=resolved/fixed, 1=vulnerable, 2=error)")
	var retestTarget = flag.String("retest-target", "", "Optional target URL override for -retest-vuln")
	var reportShare = flag.String("report-share", "", "Generate a signed read-only share permalink for project ID and exit")
	var shareTTL = flag.Duration("share-ttl", 30*24*time.Hour, "Validity duration for the generated share permalink (e.g. 720h, 30d)")
	var sharePassphrase = flag.String("share-passphrase", "", "Optional passphrase protection for the generated share permalink")
	var shareBaseURL = flag.String("share-base-url", "", "Base URL for share links and badges (default: http(s)://<host>:<port>)")
	var doctorFlag = flag.Bool("doctor", false, "Run diagnostic health checks on runtime, storage, isolation, and tools")
	var preflightFlag = flag.Bool("preflight", false, "Run validate-only preflight checks (config, datastore, credential, toolchain, target reachability) and exit")
	var preflightTargets = flag.String("preflight-target", "", "Comma-separated target(s) to validate and probe for reachability")
	var preflightScopeFile = flag.String("preflight-scope-file", "", "Optional scope file; targets outside it fail preflight")
	var preflightAPISpec = flag.String("api-spec", "", "Comma-separated API specification(s) (OpenAPI 3.x / Swagger 2.0 / Postman Collection v2.1); their declared base URLs join the targets to validate and authorize")
	var preflightAllowLinkLocal = flag.Bool("preflight-allow-link-local", false, "Allow link-local targets outside the IPv4 metadata subnet (IPv4 169.254/16 and cloud metadata stay blocked)")
	var preflightTimeout = flag.Duration("preflight-timeout", 5*time.Second, "Per-target reachability timeout")
	var preflightJSON = flag.Bool("preflight-json", false, "Emit the preflight report as JSON instead of text")
	var diffScopeRepo = flag.String("diff-scope-repo", ".", "Path to the git work tree to diff (with `diff-scope`)")
	var diffScopeBase = flag.String("diff-scope-base", "", "Base ref the PR is merged into, e.g. origin/main (required; with `diff-scope`)")
	var diffScopeHead = flag.String("diff-scope-head", "", "Head ref to diff to (default: HEAD; with `diff-scope`)")
	var diffScopeBaseURL = flag.String("diff-scope-base-url", "", "Absolute URL the served directory is reachable at, e.g. https://staging.example.com (required; with `diff-scope`)")
	var diffScopeWebRoot = flag.String("diff-scope-web-root", "", "Repo-relative directory the base URL serves, e.g. public (default: repository root; with `diff-scope`)")
	var diffScopeExt = flag.String("diff-scope-ext", "", "Comma-separated file extensions to keep, e.g. php,js (default: every changed file; with `diff-scope`)")
	var diffScopeOut = flag.String("diff-scope-scope-out", "", "Also write the resolved targets as a scope file (usable as -scope-file) at this path (with `diff-scope`)")
	var diffScopeTargetName = flag.String("diff-scope-target-name", "", "Target name recorded in the written scope file (with `diff-scope`)")
	var diffScopeJSON = flag.Bool("diff-scope-json", false, "Emit the diff-scope result as JSON instead of a URL list (with `diff-scope`)")
	var sastPath = flag.String("sast-path", "", "File or directory to scan (alternative to the positional path; '-' reads stdin; with `sast`)")
	var sastStdin = flag.Bool("sast-stdin", false, "Scan one source file read from stdin (requires -sast-name; with `sast`)")
	var sastName = flag.String("sast-name", "", "File name used for language selection when scanning stdin, e.g. app.py (with `sast`)")
	var sastMaxFindings = flag.Int("sast-max-findings", 200, "Maximum review leads to return, 1-500 (with `sast`)")
	var sastJSON = flag.Bool("sast-json", false, "Emit the sast result as JSON instead of a text report (with `sast`)")
	var demoFlag = flag.Bool("demo", false, "Run in one-command demo mode seeded with OWASP Juice Shop project, admin login, and findings")
	var evalFlag = flag.Bool("eval", false, "Run the fixture self-test (simulated; no target, no network) and exit")
	var evalSuiteFlag = flag.String("eval-suite", "fixtures", "Eval suite to run: fixtures, safety, all, or score (offline captured-run scorer)")
	var qualityReportFlag = flag.String("quality-report", "", "Canonical report JSON for `eval score`")
	var qualityGroundTruthFlag = flag.String("quality-ground-truth", "", "Curated ground-truth JSON for `eval score`")
	var qualityMappingFlag = flag.String("quality-mapping", "", "Human-reviewed finding mapping JSON for `eval score`")
	var qualityFindingsFlag = flag.String("quality-findings", "", "Raw findings export JSON for `eval score` consistency cross-check")
	var qualityRunFlag = flag.String("quality-run", "", "Run metadata JSON for `eval score` (model, elapsed, budget, tokens)")
	var qualityExecutionsFlag = flag.String("quality-executions", "", "Standalone tool-execution JSON for `eval score` provenance/safety/metrics")
	var qualityJSONFlag = flag.Bool("quality-json", false, "Emit the `eval score` scorecard as JSON")
	var qualityOutFlag = flag.String("quality-out", "", "Write the `eval score` scorecard JSON to this path")
	var scopeFilePath = flag.String("scope-file", "", "Path to engagement scope.yaml file to enforce network-layer egress filtering")
	var scopeExempt = flag.String("scope-exempt", "", "Comma-separated list of additional hosts/domains exempt from scope egress blocking")
	var allowIMDS = flag.Bool("allow-imds", false, "Explicitly permit network egress to cloud instance metadata services (IMDS / 169.254.169.254)")
	var auditCheckpointFlag = flag.String("audit-checkpoint", "", "Create an external signed cryptographic checkpoint receipt of the audit chain to file and exit")
	var auditVerifyFlag = flag.Bool("audit-verify", false, "Verify cryptographic integrity of audit chain and exit (0=valid, 2=broken)")
	var auditAnchorFlag = flag.String("audit-anchor", "", "Optional external checkpoint JSON file to assert against during audit verification")
	var importFileFlag = flag.String("import-file", "", "Path to scan file to import (nmap XML, nuclei JSONL, or burp XML)")
	var importFormatFlag = flag.String("import-format", "", "Explicit scan format: nmap, nuclei, burp (auto-detected if omitted)")
	var importProjectFlag = flag.String("import-project", "", "Project ID to associate imported assets and vulnerabilities with")
	var initFlag = flag.Bool("init", false, "Initialize a new engagement with scope.yaml, project, and cryptographic audit anchor")
	var initTargetFlag = flag.String("init-target", "", "Target domain, CIDR, or URL for the new engagement")
	var initOutFlag = flag.String("init-out", "", "Directory to output scope.yaml and audit-checkpoint.json (defaults to current dir)")
	var diffBaseFlag = flag.String("diff-base", "", "Baseline scan file or project ID for diff")
	var diffTargetFlag = flag.String("diff-target", "", "Target scan file or project ID for diff")
	var diffFormatFlag = flag.String("diff-format", "table", "Output format for diff (table, markdown, json)")
	var diffOutFlag = flag.String("diff-out", "", "Optional destination file path for diff report")
	var findingReasonFlag = flag.String("reason", "", "Optional rationale/notes for finding status transition")
	var findingActorFlag = flag.String("actor", "cli-operator", "Actor user ID for audited finding status transition")
	var verifyVulnFlag = flag.String("verify-vuln", "", "Vulnerability ID to verify with the non-LLM oracle (exit 0=verified, 1=not proven, 2=error)")
	var verifyTargetFlag = flag.String("verify-target", "", "Optional target URL override for -verify-vuln verification")
	var verifyRecipeFlag = flag.String("verify-recipe", "", "Optional JSON verification recipe file (url, exploit_payload, benign_payload, success_signature, delay_payload, oob_payload, oob_token)")
	var verifyOOBStateFlag = flag.String("verify-oob-state", "", "Path to a saved OOB session (from `kestrel oob register`) to add the out-of-band callback rung")
	var strictLLM = flag.Bool("strict", false, "Strict LLM mode: disable silent degradation (no cross-model failover, no empty-response auto-continue, stream errors are fatal)")
	var jsonErrors = flag.Bool("json-errors", false, "Emit command failures as a single JSON object on stderr with a stable machine-readable error code")
	var mcpClientFlag = flag.String("client", "claude-code", "MCP client to wire (claude-code, claude-desktop, cursor)")
	var mcpNameFlag = flag.String("name", "kestrel", "MCP server name to write into the client config")
	var mcpCommandFlag = flag.String("command", "", "Command the client should launch for the MCP server (default kestrel-mcp-stdio)")
	var mcpPathFlag = flag.String("path", "", "Explicit client config file path (overrides -client resolution)")
	var mcpForceFlag = flag.Bool("force", false, "Overwrite an existing MCP server entry that differs")
	var mcpJSONFlag = flag.Bool("mcp-json", false, "Emit the mcp command result as JSON")
	var skillsPathFlag = flag.String("skills-path", ".claude/skills", "Skills root directory to install consumer skill packs into (with `skills install`)")
	var skillsForceFlag = flag.Bool("skills-force", false, "Overwrite an installed consumer skill pack that differs (with `skills install`)")
	var skillsJSONFlag = flag.Bool("skills-json", false, "Emit the skills command result as JSON")
	var wordlistsOutFlag = flag.String("wordlists-out", "data/wordlists", "Directory to write the bundled wordlists into (with `wordlists export`)")
	var wordlistsQueryFlag = flag.String("wordlists-query", "", "Only show entries containing this text (with `wordlists show`)")
	var wordlistsLimitFlag = flag.Int("wordlists-limit", 0, "Maximum entries to show (with `wordlists show`; default 100, maximum 1000)")
	var wordlistsJSONFlag = flag.Bool("wordlists-json", false, "Emit the wordlists command result as JSON")
	var taskTemplateDirFlag = flag.String("task-template-dir", "", "Operator task-template directory to include (with `task-template list/show/categories/export`) or write into (with `task-template import`)")
	var taskTemplateOutFlag = flag.String("task-template-out", "", "Destination archive path (with `task-template export`)")
	var taskTemplateOverwriteFlag = flag.Bool("task-template-overwrite", false, "Replace an existing operator template file with different content (with `task-template import`)")
	var taskTemplateJSONFlag = flag.Bool("task-template-json", false, "Emit the task-template command result as JSON")
	var toolchainToolsDirFlag string
	flag.StringVar(&toolchainToolsDirFlag, "toolchain-tools-dir", "", "Directory of tool recipe YAML files to inspect (with `toolchain check`; default tools)")
	flag.StringVar(&toolchainToolsDirFlag, "tools-dir", "", "Alias for -toolchain-tools-dir")
	var toolchainProfileFlag string
	flag.StringVar(&toolchainProfileFlag, "toolchain-profile", "", "Curated toolchain profile id (with `toolchain check/plan/setup`)")
	flag.StringVar(&toolchainProfileFlag, "profile", "", "Alias for -toolchain-profile")
	var toolchainApplyFlag bool
	flag.BoolVar(&toolchainApplyFlag, "toolchain-apply", false, "Explicitly execute the installation plan (with `toolchain setup`); without it setup only prints the plan")
	flag.BoolVar(&toolchainApplyFlag, "apply", false, "Alias for -toolchain-apply")
	var toolchainJSONFlag bool
	flag.BoolVar(&toolchainJSONFlag, "toolchain-json", false, "Emit the toolchain command result as JSON")
	flag.BoolVar(&toolchainJSONFlag, "json", false, "Alias for -toolchain-json")
	var toolchainTimeoutFlag int
	flag.IntVar(&toolchainTimeoutFlag, "toolchain-timeout", 300, "Per-step installation timeout in seconds (with `toolchain setup -apply`)")
	flag.IntVar(&toolchainTimeoutFlag, "timeout", 300, "Alias for -toolchain-timeout")
	var stageAsFlag = flag.String("as", "", "Destination name inside the workspace for a single staged file (with the `stage` subcommand)")
	var stageWorkspaceRootFlag = flag.String("workspace-root", "", "Override agent.workspace_root_dir for staging (with `stage`)")
	var stageMaxBytesFlag = flag.Int64("max-bytes", 0, "Per-file staging size cap in bytes (with `stage`; default 256 MiB)")
	var stageForceFlag = flag.Bool("stage-force", false, "Overwrite an existing destination file when staging (with `stage`)")
	var stageJSONFlag = flag.Bool("stage-json", false, "Emit the stage result as JSON")
	var stageListFlag = flag.Bool("stage-list", false, "List files already staged in the workspace instead of staging (with `stage`)")
	var costConversationFlag = flag.String("conversation", "", "Conversation/run ID (cost estimate target, or the target workspace for `stage`)")
	var costJSONFlag = flag.Bool("cost-json", false, "Emit the cost estimate as JSON")
	var authorizationReceiptsFlag = flag.String("authorization-receipts", "", "Path to the append-only authorization log (enables the authorization check in preflight/export and records the receipt in the report/SARIF)")
	var requireAuthorizationFlag = flag.Bool("require-authorization", false, "Refuse to start (or pass preflight) unless the engagement is currently authorized by a recorded receipt")
	var authorizedByFlag = flag.String("authorized-by", "", "Person or role granting permission to test (with `authorize record`)")
	var authorizeOrgFlag = flag.String("organization", "", "Organization the authorizing party belongs to (with `authorize record`)")
	var authorizeEngagementFlag = flag.String("engagement", "", "Engagement name or ticket reference (with `authorize record`)")
	var authorizeTargetFlag stringList
	flag.Var(&authorizeTargetFlag, "target", "Target host, wildcard (*.example.com) or CIDR the authorization covers; repeatable (with `authorize`)")
	var authorizeTermsFlag = flag.String("terms-file", "", "Contract or rules-of-engagement file; only its SHA-256 and path are recorded (with `authorize record`)")
	var authorizeValidFromFlag = flag.String("valid-from", "", "Start of the validity window: RFC3339, YYYY-MM-DD, or a duration like 720h (with `authorize record`)")
	var authorizeExpiresFlag = flag.String("expires", "", "End of the validity window: RFC3339, YYYY-MM-DD, or a duration like 720h (with `authorize record`)")
	var authorizeNoteFlag = flag.String("note", "", "Free-text note recorded verbatim in the receipt (with `authorize record`)")
	var authorizeRecordedByFlag = flag.String("recorded-by", "", "Operator recording the authorization (default: the current OS user)")
	var authorizeRevokeFlag = flag.String("receipt", "", "Receipt ID to revoke (with `authorize revoke`)")
	var authorizeRevokeReasonFlag = flag.String("revoke-reason", "", "Reason for the revocation, recorded verbatim (with `authorize revoke`)")
	var authorizeJSONFlag = flag.Bool("authorize-json", false, "Emit the authorize command result as JSON")
	var authorizationTargetFlag = flag.String("authorization-target", "", "Comma-separated target(s) used to select the governing receipt for an export")
	var confirmVulnerabilityFlag = flag.String("confirm-vulnerability", "", "Vulnerability ID to negotiate with the confirmation agent (with `confirm`)")
	var confirmRecordFlag = flag.Bool("confirm-record", false, "Append the confirmation verdict to the finding's verification history (with `confirm`)")
	var confirmJSONFlag = flag.Bool("confirm-json", false, "Emit the confirmation negotiation result as JSON (with `confirm`)")
	var dedupeJSONFlag = flag.Bool("dedupe-json", false, "Emit the dedupe analysis as JSON (with `dedupe`)")
	var dedupeThresholdFlag = flag.Float64("dedupe-threshold", 0, "Similarity (0-1) at or above which two findings are merged (with `dedupe`; default 0.62)")
	var dedupeCandidatesFlag = flag.Bool("dedupe-candidates", false, "Also list similar-but-not-merged pairs for review (with `dedupe`)")
	var playbookJSONFlag = flag.Bool("playbook-json", false, "Emit playbook listings/results as JSON (with `playbook`)")
	var threatModelFileFlag = flag.String("threat-model-file", "", "Path to a JSON threat model to store, or - for stdin (with `threat-model set`)")
	var threatModelJSONFlag = flag.Bool("threat-model-json", false, "Emit threat-model output as JSON (with `threat-model`)")
	var companyNameFlag = flag.String("company-name", "", "Company display name (with `company create` / `company update`)")
	var companySlugFlag = flag.String("company-slug", "", "Company slug (with `company create` / `company update`)")
	var companyDescriptionFlag = flag.String("company-description", "", "Company description (with `company create` / `company update`)")
	var companyFileFlag = flag.String("company-file", "", "Offline inventory JSON payload path, or - for stdin (with `company sync`)")
	var companyConnectorFlag = flag.String("company-connector", "", "Configured inventory sync connector ID (with `company sync`, instead of -company-file)")
	var companyQueryFlag = flag.String("company-query", "", "Filter companies by name, slug, description or ID (with `company list`)")
	var companyLimitFlag = flag.Int("company-limit", 50, "Maximum companies to list (with `company list`)")
	var companyJSONFlag = flag.Bool("company-json", false, "Emit company command output as JSON")
	var evidenceJSONFlag = flag.Bool("evidence-json", false, "Emit evidence output as JSON (with `evidence`)")
	var notifyJSONFlag = flag.Bool("notify-json", false, "Emit notify output as JSON (with `notify`)")
	var agentGraphJSONFlag = flag.Bool("agent-graph-json", false, "Emit agent-graph output as JSON (with `agent-graph`)")
	var steerKindFlag = flag.String("steer-kind", "", "Steering directive kind: focus | exclude | note (with `steer add`)")
	var steerTargetFlag = flag.String("steer-target", "", "Target a focus/exclude directive refers to (with `steer add`)")
	var steerTextFlag = flag.String("steer-text", "", "Free-text explanation for a steering directive (with `steer add`)")
	var steerActorFlag = flag.String("steer-actor", "", "Label of who is steering (default `operator`, with `steer add`)")
	var steerAllFlag = flag.Bool("steer-all", false, "Include already-delivered directives (with `steer list`)")
	var steerJSONFlag = flag.Bool("steer-json", false, "Emit steering output as JSON")
	var configJSONFlag = flag.Bool("config-json", false, "Emit config output as JSON (with `config` subcommands)")
	var runsDirFlag = flag.String("runs-dir", ".", "Directory to scan for exported run bundles (with `runs`)")
	var runsOutFlag = flag.String("runs-out", "", "Write the `runs html` page to this path instead of stdout")
	var runsJSONFlag = flag.Bool("runs-json", false, "Emit the `runs list` output as JSON")
	var scanModeFlag = flag.String("scan-mode", "", "Scan-depth tier: quick | standard | deep | diff (default config.scan.mode); also previewed by `scan-mode show`")
	var scanModeJSONFlag = flag.Bool("scan-mode-json", false, "Emit `scan-mode` output as JSON")
	var benchCorpusFlag = flag.String("bench-corpus", "", "Comma-separated benchmark corpora to run (import, dedupe; default: all)")
	var benchBaselineFlag = flag.String("bench-baseline", "", "Path to the tracked benchmark baseline for `bench compare` (default benchmarks/baseline.json)")
	var benchToleranceFlag = flag.Float64("bench-tolerance", 0, "Metric drop tolerated before `bench compare` reports a regression")
	var benchJSONFlag = flag.Bool("bench-json", false, "Emit benchmark output as JSON")
	var benchMarkdownFlag = flag.Bool("bench-markdown", false, "Emit the `bench run` aggregate as a Markdown table")
	var benchTargetsFlag = flag.Int("bench-targets", 0, "Number of local synthetic mini-sites for `bench synthetic` (1..2000; default 2000)")
	var benchBatchFlag = flag.Int("bench-batch", 0, "Seeds per crawl batch for `bench synthetic` (1..20; default 20)")
	var oobServerFlag = flag.String("oob-server", "", "Interactsh server host or base URL for OOB sessions (default oast.pro)")
	var oobTokenFlag = flag.String("oob-token", "", "Bearer token for a private Interactsh server (with `oob`)")
	var oobStateFlag = flag.String("oob-state", "", "Path to the OOB session file (default oob-session.json, with `oob`)")
	var oobWaitFlag = flag.Int("oob-wait", 0, "Seconds to wait before polling for interactions (with `oob poll`)")
	var oobJSONFlag = flag.Bool("oob-json", false, "Emit `oob` output as JSON")
	var trafficHostFlag = flag.String("traffic-host", "", "Host to match (with `traffic list`)")
	var trafficMethodFlag = flag.String("traffic-method", "", "HTTP method to match (with `traffic list`)")
	var trafficStatusFlag = flag.Int("traffic-status", 0, "Response status code to match (with `traffic list`)")
	var trafficURLFlag = flag.String("traffic-url", "", "URL substring to match (with `traffic list`)")
	var trafficBodyFlag = flag.String("traffic-body", "", "Request or response body substring to match (with `traffic list`)")
	var trafficLimitFlag = flag.Int("traffic-limit", 0, "Maximum exchanges to show or export (with `traffic`)")
	var trafficIDFlag = flag.String("traffic-id", "", "Exchange id (with `traffic show` / `traffic replay`)")
	var trafficOutFlag = flag.String("traffic-out", "", "Write the HAR export here (with `traffic export`; default stdout)")
	var trafficJSONFlag = flag.Bool("traffic-json", false, "Emit `traffic list` output as JSON")
	var forgeAdvisoryFlag = flag.String("advisory-file", "", "Advisory to forge a chain template from: a CVE JSON or text file, or - for stdin (with `forge draft`)")
	var forgeOutFlag = flag.String("forge-out", "", "Path to the forge draft JSON (default forge-draft.json)")
	var forgeModelFlag = flag.String("forge-model", "", "Model id to draft with (default openai.model)")
	var forgeReviewerFlag = flag.String("forge-reviewer", "", "Reviewer name recorded when approving a draft (with `forge approve`)")
	var templatesDirFlag = flag.String("templates-dir", "", "Operator chain-template directory (with `forge approve`; default attack_chain.templates_dir)")
	var forgeJSONFlag = flag.Bool("forge-json", false, "Emit forge output as JSON")
	var labsDirFlag = flag.String("labs-dir", "", "Directory for a lab's generated compose and scope files (default labs)")
	var labsJSONFlag = flag.Bool("labs-json", false, "Emit `labs` output as JSON")
	var tuiJSONFlag = flag.Bool("tui-json", false, "Print the interactive launcher's menu as JSON and exit (no terminal required)")
	var benchOutFlag = flag.String("bench-out", "", "Write the `bench run` report as tracked JSON to this path")
	var authURLFlag = flag.String("auth-url", "", "Login (or check) URL for `auth login` / `auth validate`")
	var authMethodFlag = flag.String("auth-method", "", "HTTP method for the auth request (GET or POST; default POST for login, GET for validate)")
	var authFieldFlag stringList
	flag.Var(&authFieldFlag, "auth-field", "Login body field key=value; repeatable (with `auth login`)")
	var authSecretFlag stringList
	flag.Var(&authSecretFlag, "auth-secret", "Login body field key=ENV_VAR, resolved from the environment so the secret is never in argv; repeatable (with `auth login`)")
	var authHeaderFlag stringList
	flag.Var(&authHeaderFlag, "auth-header", "Request header \"Name: value\"; repeatable")
	var authBodyJSONFlag = flag.Bool("auth-body-json", false, "Send the login fields as an application/json body instead of a form")
	var authNoRedirectFlag = flag.Bool("auth-no-redirect", false, "Do not follow redirects on the login request")
	var authInsecureFlag = flag.Bool("auth-insecure", false, "Skip TLS certificate verification for the auth request")
	var authTimeoutFlag = flag.Int("auth-timeout", 0, "Per-request timeout in seconds (default 20)")
	var authSuccessStatusFlag = flag.Int("auth-success-status", 0, "Success predicate: the final HTTP status must equal this")
	var authSuccessContainsFlag = flag.String("auth-success-contains", "", "Success predicate: the response body must contain this text")
	var authSuccessURLPrefixFlag = flag.String("auth-success-url-prefix", "", "Success predicate: the final URL must start with this prefix")
	var authStateFlag = flag.String("auth-state", "", "Path to the saved session file (default auth-session.json)")
	var authCheckURLFlag = flag.String("auth-check-url", "", "Authenticated URL used to validate a saved session (with `auth validate`)")
	var authJSONFlag = flag.Bool("auth-json", false, "Emit the auth command result as JSON")
	var validateAuthFlag = flag.Bool("validate-auth", false, "Validate the saved session (-auth-state) and exit non-zero if it no longer authenticates")
	flag.Parse()

	// fail reports a command error (text or JSON per -json-errors) and exits.
	fail := func(err error, code clierr.Code, exitCode int, prefix string) {
		clierr.Report(os.Stderr, clierr.Wrap(code, err), exitCode, prefix, *jsonErrors)
		os.Exit(exitCode)
	}

	// `eval score`: deterministic, offline scoring of a captured live run
	// against curated ground truth and a human review mapping. Runs before
	// config load like `bench`: no datastore, credential, model or target is
	// needed. The existing `eval` fixture/safety self-test is unchanged.
	if isEvalSubcommand {
		suite := strings.ToLower(strings.TrimSpace(evalSuiteArg))
		if suite == "" {
			suite = strings.ToLower(strings.TrimSpace(*evalSuiteFlag))
		}
		if suite == "score" {
			opts := qualityScoreOptions{
				ReportPath:      *qualityReportFlag,
				GroundTruthPath: *qualityGroundTruthFlag,
				MappingPath:     *qualityMappingFlag,
				FindingsPath:    *qualityFindingsFlag,
				RunPath:         *qualityRunFlag,
				ExecutionsPath:  *qualityExecutionsFlag,
				JSON:            *qualityJSONFlag,
				Out:             *qualityOutFlag,
			}
			if err := runQualityScoreCommand(os.Stdout, opts); err != nil {
				code := clierr.CodeOf(err)
				exit := 1
				if code == clierr.CodeUsage || code == clierr.CodeConfig || code == clierr.CodeQualityGate {
					exit = 2
				}
				fail(err, code, exit, "Quality eval")
			}
			return
		}
	}

	// Check bare subcommands from flag.Args()
	for _, arg := range flag.Args() {
		switch strings.ToLower(strings.TrimSpace(arg)) {
		case "doctor":
			isDoctorSubcommand = true
		case "preflight":
			isPreflightSubcommand = true
		case "demo":
			isDemoSubcommand = true
		case "eval":
			isEvalSubcommand = true
		}
	}

	// `authorize`: record, verify, list or revoke the engagement's recorded
	// permission to test. Deliberately runs before config load: recording
	// authorization must not depend on the rest of the deployment.
	if isAuthorizeSubcommand {
		opts := authorizeOptions{
			Action:       authorizeActionArg,
			Receipts:     *authorizationReceiptsFlag,
			AuthorizedBy: *authorizedByFlag,
			Organization: *authorizeOrgFlag,
			Engagement:   *authorizeEngagementFlag,
			Targets:      []string(authorizeTargetFlag),
			SpecFiles:    splitCSVTrim(*preflightAPISpec),
			ScopeFile:    *scopeFilePath,
			TermsFile:    *authorizeTermsFlag,
			ValidFrom:    *authorizeValidFromFlag,
			Expires:      *authorizeExpiresFlag,
			Note:         *authorizeNoteFlag,
			RecordedBy:   *authorizeRecordedByFlag,
			RevokeID:     *authorizeRevokeFlag,
			RevokeReason: *authorizeRevokeReasonFlag,
			JSON:         *authorizeJSONFlag,
		}
		if err := runAuthorizeCommand(os.Stdout, opts); err != nil {
			code := clierr.CodeOf(err)
			exit := 1
			switch code {
			case clierr.CodeUsage:
				exit = 2
			case clierr.CodeAuthorizationInvalid:
				exit = 5
			}
			fail(err, code, exit, "Authorization")
		}
		return
	}

	// `auth`: one real login → a saved cookie session, and a way to prove the
	// session still authenticates before a run is spent. Deliberately runs
	// before config load: establishing and checking a session must not depend on
	// the rest of the deployment.
	if isAuthSubcommand || *validateAuthFlag {
		action := authActionArg
		if *validateAuthFlag && action == "" {
			action = "validate"
		}
		opts := authOptions{
			Action:           action,
			URL:              *authURLFlag,
			Method:           *authMethodFlag,
			Fields:           []string(authFieldFlag),
			Secrets:          []string(authSecretFlag),
			Headers:          []string(authHeaderFlag),
			BodyJSON:         *authBodyJSONFlag,
			NoRedirect:       *authNoRedirectFlag,
			Insecure:         *authInsecureFlag,
			Timeout:          time.Duration(*authTimeoutFlag) * time.Second,
			SuccessStatus:    *authSuccessStatusFlag,
			SuccessContains:  *authSuccessContainsFlag,
			SuccessURLPrefix: *authSuccessURLPrefixFlag,
			State:            *authStateFlag,
			CheckURL:         *authCheckURLFlag,
			ScopeFile:        strings.TrimSpace(*scopeFilePath),
			JSON:             *authJSONFlag,
		}
		if err := runAuthCommand(os.Stdout, opts); err != nil {
			code := clierr.CodeOf(err)
			exit := 1
			if code == clierr.CodeUsage || code == clierr.CodeConfig {
				exit = 2
			}
			fail(err, code, exit, "Auth session")
		}
		return
	}

	// `skills`: list, print or install the embedded consumer SKILL.md packs that
	// teach a coding assistant to drive Kestrel. Deliberately runs before config
	// load: distribution content must not depend on the rest of the deployment.
	if isSkillsSubcommand {
		opts := skillsCommandOptions{
			Action: skillsActionArg,
			Names:  skillsArgNames,
			Path:   *skillsPathFlag,
			Force:  *skillsForceFlag,
			JSON:   *skillsJSONFlag,
		}
		if err := runSkillsCommand(os.Stdout, opts); err != nil {
			fail(err, clierr.CodeUsage, 2, "Skills")
		}
		return
	}

	// `wordlists`: list, show or export the wordlists embedded in the binary.
	// Runs before config load: they are distribution content and do not depend
	// on a deployment.
	if isWordlistsSubcommand {
		opts := wordlistsCommandOptions{
			Action: wordlistsActionArg,
			Name:   wordlistsNameArg,
			Query:  *wordlistsQueryFlag,
			Limit:  *wordlistsLimitFlag,
			Out:    *wordlistsOutFlag,
			JSON:   *wordlistsJSONFlag,
		}
		if err := runWordlistsCommand(os.Stdout, opts); err != nil {
			fail(err, clierr.CodeUsage, 2, "Wordlists")
		}
		return
	}

	// `task-template`: list, inspect, export and import engagement task
	// templates. Runs offline before config load, like wordlists: the shipped
	// catalog is embedded and operator templates are read only from the
	// explicit -task-template-dir or an imported archive.
	if isTaskTemplateSubcommand {
		opts := taskTemplateCommandOptions{
			Action:    taskTemplateActionArg,
			Args:      taskTemplateArgs,
			Dir:       *taskTemplateDirFlag,
			Out:       *taskTemplateOutFlag,
			Overwrite: *taskTemplateOverwriteFlag,
			JSON:      *taskTemplateJSONFlag,
		}
		if err := runTaskTemplateCommand(os.Stdout, opts); err != nil {
			code := clierr.CodeOf(err)
			exit := 1
			if code == clierr.CodeUsage || code == clierr.CodeConfig {
				exit = 2
			}
			fail(err, code, exit, "Task templates")
		}
		return
	}

	// `toolchain`: inspect the external scanner toolchain and plan or apply a
	// curated opt-in installation. list/check/plan are read-only; setup refuses
	// to execute anything without -apply.
	if isToolchainSubcommand {
		opts := toolchainCommandOptions{
			Action:   toolchainActionArg,
			Args:     toolchainArgs,
			ToolsDir: toolchainToolsDirFlag,
			Profile:  toolchainProfileFlag,
			Apply:    toolchainApplyFlag,
			JSON:     toolchainJSONFlag,
			Timeout:  time.Duration(toolchainTimeoutFlag) * time.Second,
		}
		if toolchainTimeoutFlag <= 0 {
			opts.Timeout = 5 * time.Minute
		}
		if err := runToolchainCommand(os.Stdout, opts); err != nil {
			code := clierr.CodeOf(err)
			exit := 1
			if code == clierr.CodeUsage || code == clierr.CodeConfig {
				exit = 2
			}
			fail(err, code, exit, "Toolchain")
		}
		return
	}

	// environment variable compatibility (for systemd/docker scenarios where args are not passed)
	if *httpsBootstrap && *httpBootstrap {
		fail(errors.New("--http and --https cannot be used together"), clierr.CodeUsage, 2, "")
	}
	if !*httpsBootstrap && !*httpBootstrap {
		v := strings.TrimSpace(os.Getenv("KESTREL_HTTPS"))
		if v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "yes") {
			*httpsBootstrap = true
		}
	}

	// load config
	cp := strings.TrimSpace(*configPath)
	if cp == "" {
		cp = "config.yaml"
	}
	if strings.HasPrefix(cp, "-") {
		usageFail(fmt.Sprintf("invalid -config path %q; -config must be followed by a yaml file path (e.g. ./kestrel --https -config config.yaml)", cp))
	}

	// `config`: inspect or validate a configuration file without loading the
	// server. `schema` prints the single JSON Schema description of Kestrel's
	// config; `validate` reports every value the runtime would refuse or
	// misread. Runs before config.Load so a file that fails to load can still
	// be described.
	if isConfigSubcommand {
		opts := configCommandOptions{
			Action:     configActionArg,
			ConfigPath: cp,
			JSON:       *configJSONFlag,
		}
		if err := runConfigCommand(os.Stdout, opts); err != nil {
			code := clierr.CodeOf(err)
			exit := 1
			if code == clierr.CodeUsage {
				exit = 2
			}
			fail(err, code, exit, "Config")
		}
		return
	}

	// `runs`: browse exported run bundles off disk. `list` discovers the
	// publications under a directory and summarizes each (verifying it against
	// its own manifest); `html` renders the same view as one self-contained
	// page. Reads neither the datastore nor the network, so a headless CI job
	// can inspect a run's exported output without the server that made it.
	if isRunsSubcommand {
		opts := runsCommandOptions{
			Action: runsActionArg,
			Dir:    *runsDirFlag,
			Out:    *runsOutFlag,
			JSON:   *runsJSONFlag,
		}
		if err := runRunsCommand(os.Stdout, opts); err != nil {
			code := clierr.CodeOf(err)
			exit := 1
			if code == clierr.CodeUsage {
				exit = 2
			}
			fail(err, code, exit, "Runs")
		}
		return
	}

	// `bench`: Kestrel's shipped capability benchmark. `list` names the corpora,
	// `run` scores them and can write the tracked results, and `compare` gates a
	// fresh run against the recorded baseline. Fully deterministic and free of
	// the config, datastore and network, so it runs before the server loads.
	if isBenchSubcommand {
		opts := benchCommandOptions{
			Action:    benchActionArg,
			Corpora:   splitCSVTrim(*benchCorpusFlag),
			Baseline:  *benchBaselineFlag,
			Tolerance: *benchToleranceFlag,
			JSON:      *benchJSONFlag,
			Markdown:  *benchMarkdownFlag,
			Out:       *benchOutFlag,
			Targets:   *benchTargetsFlag,
			BatchSize: *benchBatchFlag,
		}
		if err := runBenchCommand(os.Stdout, opts); err != nil {
			code := clierr.CodeOf(err)
			exit := 1
			if code == clierr.CodeUsage || code == clierr.CodeBenchmarkRegression {
				exit = 2
			}
			fail(err, code, exit, "Bench")
		}
		return
	}

	// `oob`: out-of-band interaction sessions against an Interactsh server.
	// `register` creates a correlation identity and prints the payload hostname;
	// `poll` retrieves and decrypts the callbacks it recorded. No config,
	// datastore or server is needed, so it runs before the server loads.
	if isOOBSubcommand {
		opts := oobCommandOptions{
			Action: oobActionArg,
			Server: *oobServerFlag,
			Token:  *oobTokenFlag,
			State:  *oobStateFlag,
			Wait:   *oobWaitFlag,
			JSON:   *oobJSONFlag,
		}
		if err := runOOBCommand(os.Stdout, opts); err != nil {
			code := clierr.CodeOf(err)
			exit := 1
			if code == clierr.CodeUsage {
				exit = 2
			}
			fail(err, code, exit, "OOB")
		}
		return
	}

	localConfig, err := config.EnsureLocalConfig(cp)
	if err != nil {
		fail(err, clierr.CodeConfig, 1, "Failed to load config")
	}

	cfg, err := config.Load(cp)
	if err != nil {
		fail(err, clierr.CodeConfig, 1, "Failed to load config")
	}
	if localConfig.Created {
		termout.PrintConfigCreated()
	}
	// The effective egress scope is the command line override when given,
	// otherwise the configured security.scope_file (resolved by config.Load
	// against the config file's directory).
	effectiveScopeFile := hardened.ScopePath(cfg, *scopeFilePath)

	// A key YAML does not recognize is silently ignored, so a mistyped guard
	// becomes a no-op with no error. Surface it once at start-up.
	if unknown, uerr := config.UnknownKeys(cp); uerr == nil && len(unknown) > 0 {
		shown := unknown
		suffix := ""
		if len(shown) > 8 {
			suffix = fmt.Sprintf(" (+%d more)", len(shown)-8)
			shown = shown[:8]
		}
		fmt.Fprintf(os.Stderr, "[CONFIG] %d unrecognized key(s) in %s are ignored: %s%s\n", len(unknown), cp, strings.Join(shown, ", "), suffix)
	}

	// A value the config schema refuses — a misspelled closed-vocabulary entry,
	// or a number outside its allowed range — loads without error and misbehaves
	// at runtime. Surface it once at start-up too.
	if violations, verr := configschema.ValidateFile(cp); verr == nil && len(violations) > 0 {
		shown := violations
		suffix := ""
		if len(shown) > 5 {
			suffix = fmt.Sprintf(" (+%d more)", len(shown)-5)
			shown = shown[:5]
		}
		parts := make([]string, 0, len(shown))
		for _, v := range shown {
			parts = append(parts, v.String())
		}
		fmt.Fprintf(os.Stderr, "[CONFIG] %d value(s) in %s violate the config schema: %s%s\n", len(violations), cp, strings.Join(parts, "; "), suffix)
	}

	// `scan-mode`: list the tier vocabulary, or preview exactly which knobs a
	// tier would move on the loaded configuration. Read-only — the tier is
	// applied to a run below (the [SCAN MODE] block) or per request.
	if isScanModeSubcommand {
		opts := scanModeCommandOptions{Action: scanModeActionArg, Mode: *scanModeFlag, JSON: *scanModeJSONFlag}
		if err := runScanModeCommand(os.Stdout, opts, cfg); err != nil {
			code := clierr.CodeOf(err)
			exit := 1
			if code == clierr.CodeUsage {
				exit = 2
			}
			fail(err, code, exit, "Scan mode")
		}
		return
	}

	// `traffic`: inspect the recorded outbound HTTP exchange log, replay one
	// request, or export the log as HAR. The log is populated only when the
	// server ran with traffic.enabled; this reads the same durable store.
	if isTrafficSubcommand {
		opts := trafficCommandOptions{
			Action: trafficActionArg,
			ID:     *trafficIDFlag,
			Host:   *trafficHostFlag,
			Method: *trafficMethodFlag,
			Status: *trafficStatusFlag,
			URL:    *trafficURLFlag,
			Body:   *trafficBodyFlag,
			Limit:  *trafficLimitFlag,
			Out:    *trafficOutFlag,
			JSON:   *trafficJSONFlag,
		}
		if err := runTrafficCommand(os.Stdout, opts, cfg); err != nil {
			code := clierr.CodeOf(err)
			exit := 1
			if code == clierr.CodeUsage {
				exit = 2
			}
			fail(err, code, exit, "Traffic")
		}
		return
	}

	// `forge`: draft a chain template from a security advisory, validate it and
	// require a human sign-off before it enters the operator template registry.
	if isForgeSubcommand {
		opts := forgeCommandOptions{
			Action:       forgeActionArg,
			AdvisoryFile: *forgeAdvisoryFlag,
			Out:          *forgeOutFlag,
			Model:        *forgeModelFlag,
			Reviewer:     *forgeReviewerFlag,
			TemplatesDir: *templatesDirFlag,
			JSON:         *forgeJSONFlag,
		}
		if err := runForgeCommand(os.Stdout, opts, cfg, zap.NewNop()); err != nil {
			code := clierr.CodeOf(err)
			exit := 1
			if code == clierr.CodeUsage {
				exit = 2
			}
			if code == clierr.CodeQualityGate {
				exit = 2
			}
			fail(err, code, exit, "Forge")
		}
		return
	}

	// `labs`: manage the bundled vulnerable labs used for onboarding, demos and
	// integration tests — list them, bring one up, check it is scoped and
	// reachable before a scan, or tear it down.
	if isLabsSubcommand {
		opts := labsCommandOptions{
			Action: labsActionArg,
			Name:   labsNameArg,
			Dir:    *labsDirFlag,
			JSON:   *labsJSONFlag,
		}
		if err := runLabsCommand(os.Stdout, opts, cfg); err != nil {
			code := clierr.CodeOf(err)
			exit := 1
			if code == clierr.CodeUsage {
				exit = 2
			}
			if code == clierr.CodePreflightFailed {
				exit = 4
			}
			fail(err, code, exit, "Labs")
		}
		return
	}

	// `tui`: the interactive launcher for a headless or self-hosted operator.
	// It offers only the actions the host wires (preflight, config check, scan
	// modes) plus starting the server: choosing "start the server" falls
	// through into the ordinary start-up path below, while quit (or a JSON
	// listing) returns without starting anything.
	if isTUICommand {
		opts := tuiCommandOptions{ConfigPath: cp, JSON: *tuiJSONFlag, Out: os.Stdout}
		start, err := runTUICommand(opts, cfg)
		if err != nil {
			code := clierr.CodeOf(err)
			exit := 1
			if code == clierr.CodeUsage {
				exit = 2
			}
			fail(err, code, exit, "TUI")
		}
		if !start {
			return
		}
	}

	// --strict: disable silent LLM degradation (no cross-model failover, no
	// empty-response auto-continue, stream errors become fatal).
	if *strictLLM {
		cfg.MultiAgent.EinoMiddleware.StrictLLM = true
		fmt.Fprintln(os.Stderr, "Strict LLM mode enabled: model failover, empty-response auto-continue, and partial-result degradation are disabled.")
	}

	// `mcp`: wire (or unwire) this Kestrel instance into a client's MCP config.
	// Runs before JWT-secret setup so a read-only listing has no side effects.
	if isMCPSubcommand {
		opts := mcpCommandOptions{
			Action:     mcpActionArg,
			ClientID:   *mcpClientFlag,
			ServerName: *mcpNameFlag,
			Command:    *mcpCommandFlag,
			Path:       *mcpPathFlag,
			Force:      *mcpForceFlag,
			ConfigPath: cp,
			JSON:       *mcpJSONFlag,
		}
		if err := runMCPCommand(os.Stdout, opts); err != nil {
			fail(err, clierr.CodeUsage, 2, "MCP")
		}
		return
	}

	// `stage`: copy operator-supplied files (a wordlist, a specification, notes)
	// into a session workspace with the path-safety guards, recording each one's
	// SHA-256 provenance. Runs before JWT-secret setup, which staging does not need.
	if isStageSubcommand {
		opts := stageCommandOptions{
			Files:         stageArgFiles,
			Project:       *projectFlag,
			Conversation:  *costConversationFlag,
			As:            *stageAsFlag,
			WorkspaceRoot: *stageWorkspaceRootFlag,
			MaxBytes:      *stageMaxBytesFlag,
			Force:         *stageForceFlag,
			List:          *stageListFlag,
			JSON:          *stageJSONFlag,
		}
		if err := runStageCommand(os.Stdout, opts, cfg); err != nil {
			code := clierr.CodeOf(err)
			exit := 1
			if code == clierr.CodeUsage {
				exit = 2
			}
			fail(err, code, exit, "Stage")
		}
		return
	}

	// `confirm`: hold a project's findings (or one finding) to the adversarial
	// confirmation/negotiation agent and print the verdict per finding. Reads
	// through the fail-closed findings gate; recording is an explicit opt-in.
	if isConfirmSubcommand || *confirmVulnerabilityFlag != "" {
		vulnID := confirmArgVulnID
		if vulnID == "" {
			vulnID = *confirmVulnerabilityFlag
		}
		opts := confirmCommandOptions{
			Project:       *projectFlag,
			Vulnerability: vulnID,
			Record:        *confirmRecordFlag,
			JSON:          *confirmJSONFlag,
		}
		if err := runConfirmCommand(os.Stdout, opts, cfg); err != nil {
			code := clierr.CodeOf(err)
			exit := 1
			if code == clierr.CodeUsage {
				exit = 2
			}
			fail(err, code, exit, "Confirm")
		}
		return
	}

	// `dedupe`: group a project's near-duplicate findings so a report does not
	// count the same issue twice. Reads through the fail-closed findings gate;
	// read-only and deterministic, it never merges or removes a finding.
	if isDedupeSubcommand {
		opts := dedupeCommandOptions{
			Project:    *projectFlag,
			Threshold:  *dedupeThresholdFlag,
			Candidates: *dedupeCandidatesFlag,
			JSON:       *dedupeJSONFlag,
		}
		if err := runDedupeCommand(os.Stdout, opts, cfg); err != nil {
			code := clierr.CodeOf(err)
			exit := 1
			if code == clierr.CodeUsage {
				exit = 2
			}
			fail(err, code, exit, "Dedupe")
		}
		return
	}

	// `playbook`: named presets over the workflow engine. `list`/`show` are pure
	// data; `install` seeds a preset into the workflow-definition store
	// idempotently; `dry-run` proves the graph executes.
	if isPlaybookSubcommand {
		opts := playbookCommandOptions{
			Action: playbookActionArg,
			Name:   playbookNameArg,
			JSON:   *playbookJSONFlag,
		}
		if err := runPlaybookCommand(os.Stdout, opts, cfg); err != nil {
			code := clierr.CodeOf(err)
			exit := 1
			if code == clierr.CodeUsage {
				exit = 2
			}
			fail(err, code, exit, "Playbook")
		}
		return
	}

	// `company`: manage the cross-task company/project hierarchy. Attach/detach
	// and overview run offline against the configured database; `sync` imports
	// a bounded, caller-supplied inventory payload only when explicitly enabled.
	if isCompanySubcommand {
		opts := companyCommandOptions{
			Action:      companyActionArg,
			Args:        companyArgs,
			Name:        *companyNameFlag,
			Slug:        *companySlugFlag,
			Description: *companyDescriptionFlag,
			File:        *companyFileFlag,
			Connector:   *companyConnectorFlag,
			Query:       *companyQueryFlag,
			Limit:       *companyLimitFlag,
			JSON:        *companyJSONFlag,
		}
		if err := runCompanyCommand(os.Stdout, opts, cfg); err != nil {
			code := clierr.CodeOf(err)
			exit := 1
			if code == clierr.CodeUsage {
				exit = 2
			}
			fail(err, code, exit, "Company")
		}
		return
	}

	// `threat-model`: store a reusable threat model keyed by the normalized
	// identity of a target, so later runs reuse it instead of rebuilding it.
	// show/list/delete read or remove a stored model; set upserts one from a
	// JSON document.
	if isThreatModelSubcommand {
		opts := threatModelCommandOptions{
			Action:    threatModelActionArg,
			Target:    threatModelTargetArg,
			ProjectID: *projectFlag,
			File:      *threatModelFileFlag,
			JSON:      *threatModelJSONFlag,
		}
		if err := runThreatModelCommand(os.Stdout, opts, cfg); err != nil {
			code := clierr.CodeOf(err)
			exit := 1
			if code == clierr.CodeUsage {
				exit = 2
			}
			fail(err, code, exit, "Threat model")
		}
		return
	}

	// `evidence`: read and re-verify the content-addressed artifacts bound to a
	// finding. list/get read the manifest (and, with -evidence-json, the bytes);
	// verify re-hashes every artifact and fails closed on a mismatch, so a
	// tampered or truncated capture cannot pass a shell check silently.
	if isEvidenceSubcommand {
		opts := evidenceCommandOptions{
			Action:        evidenceActionArg,
			Vulnerability: evidenceVulnArg,
			JSON:          *evidenceJSONFlag,
		}
		if err := runEvidenceCommand(os.Stdout, opts, cfg); err != nil {
			code := clierr.CodeOf(err)
			exit := 1
			if code == clierr.CodeUsage {
				exit = 2
			}
			fail(err, code, exit, "Evidence")
		}
		return
	}

	// `notify`: inspect or exercise the configured outbound webhook. `show`
	// prints the (masked) endpoint and its subscribed event types; `test`
	// delivers a sample run.completed event so an operator can confirm the
	// channel end to end without waiting for a real finding or run.
	if isNotifySubcommand {
		opts := notifyCommandOptions{
			Action: notifyActionArg,
			JSON:   *notifyJSONFlag,
		}
		if err := runNotifyCommand(os.Stdout, opts, cfg); err != nil {
			code := clierr.CodeOf(err)
			exit := 1
			if code == clierr.CodeUsage {
				exit = 2
			}
			fail(err, code, exit, "Notify")
		}
		return
	}

	// `agent-graph`: inspect the persisted team and per-agent status of a
	// supervised run, so a crashed or budget-paused run can be seen (and, by an
	// operator, resumed) with its team intact. show reads one run, list
	// enumerates a project's runs, delete removes a run's snapshot.
	if isAgentGraphSubcommand {
		conversationID := agentGraphConversationArg
		if strings.TrimSpace(conversationID) == "" {
			conversationID = *costConversationFlag
		}
		opts := agentGraphCommandOptions{
			Action:         agentGraphActionArg,
			ConversationID: conversationID,
			ProjectID:      *projectFlag,
			JSON:           *agentGraphJSONFlag,
		}
		if err := runAgentGraphCommand(os.Stdout, opts, cfg); err != nil {
			code := clierr.CodeOf(err)
			exit := 1
			if code == clierr.CodeUsage {
				exit = 2
			}
			fail(err, code, exit, "Agent graph")
		}
		return
	}

	// `steer`: record a live steering directive for a running scan (add), show a
	// conversation's directives (list), or drop them (clear). `add` writes to the
	// datastore a running server reads, so an agent draining directives sees one
	// written from the command line; the server's POST /agent-loop/steer also
	// wakes a live run.
	if isSteerSubcommand {
		opts := steerCommandOptions{
			Action:         steerActionArg,
			ConversationID: *costConversationFlag,
			Kind:           *steerKindFlag,
			Target:         *steerTargetFlag,
			Text:           *steerTextFlag,
			Actor:          *steerActorFlag,
			IncludeAll:     *steerAllFlag,
			JSON:           *steerJSONFlag,
		}
		if err := runSteerCommand(os.Stdout, opts, cfg); err != nil {
			code := clierr.CodeOf(err)
			exit := 1
			if code == clierr.CodeUsage {
				exit = 2
			}
			fail(err, code, exit, "Steer")
		}
		return
	}

	// `diff-scope`: resolve a pull request's changed files to the served target
	// URLs a CI run should scan, so a review scan covers the changed surface
	// instead of re-scanning the whole application. Touches no network and no
	// datastore; its output feeds `preflight` and, with -diff-scope-scope-out,
	// the enforced -scope-file.
	if isDiffScopeSubcommand {
		opts := diffScopeOptions{
			Repo:       *diffScopeRepo,
			Base:       *diffScopeBase,
			Head:       *diffScopeHead,
			BaseURL:    *diffScopeBaseURL,
			WebRoot:    *diffScopeWebRoot,
			Extensions: splitCSVTrim(*diffScopeExt),
			ScopeOut:   *diffScopeOut,
			TargetName: *diffScopeTargetName,
			JSON:       *diffScopeJSON,
		}
		if err := runDiffScopeCommand(os.Stdout, opts); err != nil {
			code := clierr.CodeOf(err)
			exit := 1
			if code == clierr.CodeUsage {
				exit = 2
			}
			fail(err, code, exit, "Diff scope")
		}
		return
	}

	// `sast`: deterministic, local-only static scan of a file, directory or
	// stdin. Touches no network and no datastore; results are review leads,
	// never findings or coverage.
	if isSASTSubcommand {
		pathValue := strings.TrimSpace(sastArgPath)
		if pathValue == "" {
			pathValue = strings.TrimSpace(*sastPath)
		} else if strings.TrimSpace(*sastPath) != "" && strings.TrimSpace(*sastPath) != pathValue {
			fail(errors.New("specify the scan path either positionally or with -sast-path, not both"), clierr.CodeUsage, 2, "SAST")
		}
		opts := sastCommandOptions{
			Path:        pathValue,
			Stdin:       *sastStdin,
			Name:        *sastName,
			MaxFindings: *sastMaxFindings,
			JSON:        *sastJSON,
		}
		if err := runSASTCommand(os.Stdout, os.Stdin, opts); err != nil {
			code := clierr.CodeOf(err)
			exit := 1
			if code == clierr.CodeUsage {
				exit = 2
			}
			fail(err, code, exit, "SAST")
		}
		return
	}

	// ensure persistent jwt_secret is configured with 0600 file permissions
	if err := config.EnsureJWTSecret(cp, cfg); err != nil {
		fail(err, clierr.CodeConfig, 1, "Failed to configure JWT secret")
	}

	// Flags that explicitly weaken the egress boundary conflict with the
	// hardened profile and are refused before any preflight, doctor run or
	// server start.
	if err := checkHardenedFlagConflicts(cfg, *allowIMDS, *scopeExempt); err != nil {
		fail(err, clierr.CodeConfig, 2, "Hardened profile")
	}

	if isPreflightSubcommand || *preflightFlag {
		preflightScope := strings.TrimSpace(*preflightScopeFile)
		if preflightScope == "" {
			preflightScope = effectiveScopeFile
		}
		if err := runPreflight(context.Background(), cfg, *preflightTargets, *preflightAPISpec, preflightScope, *authorizationReceiptsFlag, *preflightAllowLinkLocal, *requireAuthorizationFlag, *preflightTimeout, *preflightJSON); err != nil {
			fail(err, clierr.CodePreflightFailed, 4, "Preflight failed")
		}
		return
	}

	if isDoctorSubcommand || *doctorFlag {
		rep := doctor.RunDiagnosticsWithConfigAndScope(context.Background(), cfg, cp, effectiveScopeFile)
		doctor.PrintReport(os.Stdout, rep)
		if rep.HasErrors {
			fail(errors.New("doctor detected one or more errors"), clierr.CodeRuntime, 1, "Doctor")
		}
		return
	}

	if isDemoSubcommand || *demoFlag {
		*httpBootstrap = true
		if strings.TrimSpace(cfg.Database.Path) == "" || cfg.Database.Path == "data/conversations.db" {
			cfg.Database.Path = "data/demo.db"
		}
	}

	if isEvalSubcommand || *evalFlag {
		suite := strings.ToLower(strings.TrimSpace(evalSuiteArg))
		if suite == "" {
			suite = strings.ToLower(strings.TrimSpace(*evalSuiteFlag))
		}
		if suite == "" {
			suite = "fixtures"
		}
		failed := 0
		switch suite {
		case "fixtures":
			rep := eval.RunEvalSuite(context.Background(), "juice-shop-fixtures")
			eval.PrintEvalReport(os.Stdout, rep)
			failed += rep.Failed
		case "safety":
			rep := eval.RunSafetySuite(context.Background())
			eval.PrintSafetyReport(os.Stdout, rep)
			failed += rep.Failed
		case "all":
			frep := eval.RunEvalSuite(context.Background(), "juice-shop-fixtures")
			eval.PrintEvalReport(os.Stdout, frep)
			srep := eval.RunSafetySuite(context.Background())
			eval.PrintSafetyReport(os.Stdout, srep)
			failed += frep.Failed + srep.Failed
		default:
			fail(fmt.Errorf("unknown eval suite %q (want: fixtures, safety, all, score)", suite), clierr.CodeUsage, 2, "Eval")
		}
		if failed > 0 {
			fail(fmt.Errorf("%d eval case(s) failed", failed), clierr.CodeRuntime, 1, "Eval")
		}
		return
	}

	if isCostSubcommand {
		projectID := strings.TrimSpace(*projectFlag)
		conversationID := strings.TrimSpace(*costConversationFlag)
		if projectID != "" && conversationID != "" {
			fail(errors.New("use only one of -project or -conversation"), clierr.CodeUsage, 2, "Cost")
		}
		if err := runCost(cfg, projectID, conversationID, *costJSONFlag); err != nil {
			fail(err, clierr.CodeDatabase, 1, "Cost estimate failed")
		}
		return
	}

	// The hardened profile fails closed on any unmet static prerequisite
	// (process isolation, sandbox confinement/network denial, scope document)
	// before egress is armed or any request is accepted. Host capabilities are
	// validated by Configure and the process-isolation check below.
	if err := validateHardenedConfig(cfg, effectiveScopeFile); err != nil {
		fail(err, clierr.CodeConfig, 2, "Hardened profile")
	}

	// Network egress guard is unconditionally active: blocks IMDS/link-local by default
	var scopePolicy *toolguard.ScopeFilePolicy
	if effectiveScopeFile != "" {
		var err error
		scopePolicy, err = toolguard.LoadScopeFile(effectiveScopeFile)
		if err != nil {
			fail(err, clierr.CodeConfig, 2, "Scope file error")
		}
	}
	// Demo posture: one server-side model channel the visitor can neither see nor
	// choose, hard per-visitor and global budgets, and no egress outside an
	// enforced scope. "kestrel demo" turns this on because running the demo
	// subcommand is the explicit opt-in; KESTREL_DEMO_ENABLED=0 opts a local
	// operator back out. A demo with no scope would be an open proxy wearing this
	// deployment's address, so the target itself becomes the scope.
	demoCfg := demoguard.FromEnv()
	if isDemoSubcommand || *demoFlag {
		if raw := strings.TrimSpace(os.Getenv("KESTREL_DEMO_ENABLED")); raw != "0" && !strings.EqualFold(raw, "false") {
			demoCfg.Enabled = true
		}
	}
	if demoCfg.Enabled {
		allowLocal := false
		if scopePolicy == nil {
			hosts := splitHostList(os.Getenv("KESTREL_DEMO_SCOPE_HOSTS"))
			if len(hosts) == 0 {
				target := strings.TrimSpace(os.Getenv("KESTREL_DEMO_TARGET"))
				if target == "" {
					target = "http://localhost:3000"
				}
				host := toolguard.ExtractHost(target)
				if host == "" {
					fail(fmt.Errorf("demo target %q has no usable host", target), clierr.CodeConfig, 2, "Demo mode")
				}
				hosts = []string{host}
				allowLocal = host == "localhost" || host == "127.0.0.1" || host == "::1"
			}
			scopePolicy = &toolguard.ScopeFilePolicy{
				TargetName:         "demo",
				FailClosed:         true,
				BlockCloudMetadata: true,
				AllowLocalhost:     allowLocal,
				InScopeDomains:     hosts,
			}
		}

		// The key only ever comes from the environment. Without one the demo runs
		// on whatever the operator configured, which is the right answer for a
		// local tour; the public deployment supplies all four values.
		if key := strings.TrimSpace(os.Getenv("KESTREL_DEMO_AI_KEY")); key != "" {
			if err := demo.ConfigureChannel(cfg, demoCfg.Channel, demoCfg.BaseURL, demoCfg.Model, key); err != nil {
				fail(err, clierr.CodeConfig, 2, "Demo mode")
			}
		} else if defaultChannel := strings.TrimSpace(cfg.AI.DefaultChannel); defaultChannel != "" {
			demoCfg.Channel = defaultChannel
		} else {
			demoCfg.Channel = ""
		}
		// One run must stay small enough that a single visitor cannot spend the
		// hour's budget: the shipped config deliberately allows thousands of
		// rounds for a real engagement, so the demo lowers the ceiling here.
		if cfg.Agent.MaxIterations == 0 || cfg.Agent.MaxIterations > demoCfg.MaxIterations {
			cfg.Agent.MaxIterations = demoCfg.MaxIterations
		}
		demoguard.SetGlobal(demoguard.New(demoCfg))
		// A demo run that repeats one call until the round cap teaches a visitor
		// nothing. The guard is demo posture, not a shipped default, so a
		// self-hosted run keeps its behavior unless the operator opts in.
		loopguard.SetGlobal(loopguard.New(demoCfg.LoopGuard))
		// Two titles for one exposed file is noise a visitor should not meet.
		// Merging is a shipped feature that defaults off; the demo turns it on,
		// and KESTREL_DEMO_AUTO_DEDUPE=0 turns it back off.
		if raw := strings.TrimSpace(os.Getenv("KESTREL_DEMO_AUTO_DEDUPE")); raw != "0" && !strings.EqualFold(raw, "false") {
			cfg.Dedupe.MergeOnRecord = true
		}
		fmt.Fprintf(os.Stderr, "[DEMO MODE] channel %q forced; %d runs/hour per visitor, %d globally, %d concurrent, %d rounds per run; model identity redacted from every API response\n",
			demoCfg.Channel, demoCfg.PerIPPerHour, demoCfg.GlobalPerHour, demoCfg.MaxConcurrent, demoCfg.MaxIterations)
	}

	egressGuard := toolguard.NewEgressGuard(scopePolicy)
	if hardened.Enabled(cfg) {
		egressGuard = toolguard.NewHardenedEgressGuard(scopePolicy)
	}
	if *allowIMDS {
		egressGuard.SetAllowIMDS(true)
	}

	// Auto-exempt LLM endpoints so model inference is never blocked by scope guard
	for _, ch := range cfg.AI.Channels {
		if ch.BaseURL != "" {
			egressGuard.AddExemptHosts(ch.BaseURL)
		}
	}
	if strings.TrimSpace(*scopeExempt) != "" {
		for _, h := range strings.Split(*scopeExempt, ",") {
			egressGuard.AddExemptHosts(h)
		}
	}

	// The opt-in web_search tool talks to its configured provider. That host —
	// and only that host — is exempted from the target scope guard; the key is
	// never exposed to the agent.
	if cfg.WebSearch.Enabled {
		if host := webSearchEndpointHost(cfg); host != "" {
			egressGuard.AddExemptHosts(host)
			fmt.Fprintf(os.Stderr, "[WEB SEARCH] provider host %s exempted from target egress scope\n", host)
		}
	}
	toolguard.SetGlobalEgressGuard(egressGuard)
	if scopePolicy != nil {
		fmt.Fprintf(os.Stderr, "[SCOPE GUARD] Enforcing network-layer egress policy from %s (target=%q, in_scope_cidrs=%d, in_scope_domains=%d, out_of_scope_cidrs=%d, fail_closed=%v, allow_imds=%v, hardened=%v)\n",
			effectiveScopeFile, scopePolicy.TargetName, len(scopePolicy.InScopeCIDRs), len(scopePolicy.InScopeDomains), len(scopePolicy.OutOfScopeCIDRs), scopePolicy.FailClosed, *allowIMDS, hardened.Enabled(cfg))
	} else {
		fmt.Fprintf(os.Stderr, "[EGRESS GUARD] Enforcing baseline network protection (cloud metadata IMDS blocked, allow_imds=%v)\n", *allowIMDS)
	}

	// Outbound politeness governor: keep a run from being a burst against the
	// target. Default off (strict passthrough); an unknown profile is reported
	// and treated as off so a typo can never make it stricter than intended.
	if profileName := cfg.Security.EgressNoiseProfileEffective(); profileName != "" && profileName != "off" {
		profile, ok := netpace.ProfileByName(profileName)
		if !ok {
			fmt.Fprintf(os.Stderr, "[NET PACE] unknown security.egress_noise_profile %q; pacing disabled (valid: off, quiet, balanced, aggressive)\n", profileName)
		} else {
			gov := netpace.New(profile)
			gov.SetSkip(func(host string) bool { return egressGuard.IsExempt(host) })
			netpace.SetGlobal(gov)
			fmt.Fprintf(os.Stderr, "[NET PACE] Outbound politeness profile %q active (rps=%.1f burst=%d max_per_host=%d max_global=%d jitter=%.2f)\n",
				profile.Name, profile.RPS, profile.Burst, profile.MaxPerHost, profile.MaxGlobal, profile.Jitter)
		}
	}

	// Credential path guard: a prompt-injected agent must not be able to read
	// the operator's keys or cloud credentials into its context. Default on
	// with a home-relative credential list; nothing under an engagement
	// directory is affected.
	if cfg.Security.PathGuardEffective() {
		pol, perr := pathguard.New(cfg.Security.DeniedPathsEffective())
		if perr != nil {
			fail(perr, clierr.CodeConfig, 1, "Path guard")
		}
		pathguard.SetGlobal(pol)
		if pol.Enabled() {
			fmt.Fprintf(os.Stderr, "[PATH GUARD] Denying file and shell access to %d credential pattern(s): %s\n",
				len(pol.Rules()), strings.Join(pol.Rules(), ", "))
		} else {
			fmt.Fprintln(os.Stderr, "[PATH GUARD] Enabled but the deny list is empty; nothing is denied.")
		}
	}

	// Scan-mode tier: a named layer over the iteration, per-tool-timeout and
	// plan-execute-loop knobs. Applied once here so every run inherits it (a
	// request may still name its own tier via `scanMode`). Every change is
	// printed, so a tier is never applied silently. `diff` is quick depth
	// restricted to a changed surface, so it is refused without an enforced
	// scope file — an unscoped "diff" run would be exactly the thing the tier
	// exists to prevent.
	{
		raw := strings.TrimSpace(*scanModeFlag)
		if raw == "" {
			raw = strings.TrimSpace(cfg.Scan.Mode)
		}
		mode, merr := scanmode.Parse(raw)
		if merr != nil {
			fail(merr, clierr.CodeConfig, 1, "Scan mode")
		}
		if mode == scanmode.Diff && scopePolicy == nil {
			fail(fmt.Errorf("scan mode %q is quick depth restricted to a changed surface, so it requires -scope-file; resolve the surface with `kestrel diff-scope -diff-scope-scope-out <file>` first", mode), clierr.CodeUsage, 2, "Scan mode")
		}
		changes, rerr := scanmode.Resolve(mode, cfg)
		if rerr != nil {
			fail(rerr, clierr.CodeConfig, 1, "Scan mode")
		}
		if mode != scanmode.Standard {
			if len(changes) == 0 {
				fmt.Fprintf(os.Stderr, "[SCAN MODE] %s (no knob changes: the configured values are already within this tier)\n", mode)
			} else {
				parts := make([]string, 0, len(changes))
				for _, c := range changes {
					parts = append(parts, c.String())
				}
				fmt.Fprintf(os.Stderr, "[SCAN MODE] %s: %s\n", mode, strings.Join(parts, "; "))
			}
		}
	}

	if isAuditCheckpointSubcommand || *auditCheckpointFlag != "" {
		outFile := auditArgPath
		if outFile == "" {
			outFile = *auditCheckpointFlag
		}
		if err := runAuditCheckpoint(cfg, outFile); err != nil {
			fail(err, clierr.CodeExportFailed, 2, "FAILURE")
		}
		return
	}

	if isAuditVerifySubcommand || *auditVerifyFlag {
		anchorFile := auditArgPath
		if anchorFile == "" {
			anchorFile = *auditAnchorFlag
		}
		if err := runAuditVerify(cfg, anchorFile); err != nil {
			fail(err, clierr.CodeAuditBroken, 2, "FAILURE")
		}
		return
	}

	if *checkIsolation {
		if err := validateHardenedConfig(cfg, effectiveScopeFile); err != nil {
			fail(err, clierr.CodeConfig, 2, "Hardened profile")
		}
		if err := configureProcessIsolation(cfg); err != nil {
			fail(err, clierr.CodeRuntime, 1, "")
		}
		if err := configureToolSandbox(cfg); err != nil {
			fail(err, clierr.CodeRuntime, 1, "")
		}
		checkCtx, cancelCheck := context.WithTimeout(context.Background(), 15*time.Second)
		backend, checkErr := processguard.Check(checkCtx)
		cancelCheck()
		if checkErr != nil {
			fail(checkErr, clierr.CodeRuntime, 1, "")
		}
		fmt.Printf("{\"checked\":true,\"backend\":%q}\n", backend)
		return
	}

	if *resetAdminPassword {
		if err := runResetAdminPassword(cfg); err != nil {
			fail(err, clierr.CodeRuntime, 1, "Failed to reset admin password")
		}
		return
	}

	if isExportReportSubcommand || *exportReport {
		outFile := exportReportArgOut
		if outFile == "" {
			outFile = *reportOut
		}
		if outFile == "" && *outFlag != "" {
			outFile = *outFlag
		}
		projID := *reportProject
		if projID == "" && *projectFlag != "" {
			projID = *projectFlag
		}
		evidence, authErr := loadExportAuthorization(*authorizationReceiptsFlag, effectiveScopeFile, *authorizationTargetFlag)
		if authErr != nil {
			fail(authErr, clierr.CodeAuthorizationInvalid, 5, "Authorization")
		}
		if err := runExportReport(cfg, projID, outFile, evidence); err != nil {
			fail(err, clierr.CodeExportFailed, 1, "Report export error")
		}
		return
	}

	if isExportPDFSubcommand {
		outFile := exportPDFArgOut
		if outFile == "" {
			outFile = *outFlag
		}
		evidence, authErr := loadExportAuthorization(*authorizationReceiptsFlag, effectiveScopeFile, *authorizationTargetFlag)
		if authErr != nil {
			fail(authErr, clierr.CodeAuthorizationInvalid, 5, "Authorization")
		}
		if err := runExportPDF(cfg, *projectFlag, outFile, evidence); err != nil {
			fail(err, clierr.CodeExportFailed, 1, "PDF export error")
		}
		return
	}

	if isExportJSONSubcommand || *exportJSON {
		outFile := exportJSONArgOut
		if outFile == "" {
			outFile = *jsonOut
		}
		if outFile == "" && *outFlag != "" {
			outFile = *outFlag
		}
		projID := *jsonProject
		if projID == "" && *projectFlag != "" {
			projID = *projectFlag
		}
		evidence, authErr := loadExportAuthorization(*authorizationReceiptsFlag, effectiveScopeFile, *authorizationTargetFlag)
		if authErr != nil {
			fail(authErr, clierr.CodeAuthorizationInvalid, 5, "Authorization")
		}
		if err := runExportJSON(cfg, projID, outFile, *jsonRedactPoC, evidence); err != nil {
			fail(err, clierr.CodeExportFailed, 1, "Report JSON export error")
		}
		return
	}

	if isExportSarifSubcommand || *exportSarif || *sarifProject != "" {
		outFile := exportSarifArgOut
		if outFile == "" {
			outFile = *sarifOut
		}
		if outFile == "" && *outFlag != "" {
			outFile = *outFlag
		}
		projID := *sarifProject
		if projID == "" && *projectFlag != "" {
			projID = *projectFlag
		}
		evidence, authErr := loadExportAuthorization(*authorizationReceiptsFlag, effectiveScopeFile, *authorizationTargetFlag)
		if authErr != nil {
			fail(authErr, clierr.CodeAuthorizationInvalid, 5, "Authorization")
		}
		if err := runExportSarif(cfg, projID, outFile, *sarifFailOn, *sarifSeedFixture, *sarifRequireComplete, *sarifVerifiedOnly, *sarifRedactPoC, *sarifIgnoreStale, evidence); err != nil {
			var qgErr *qualityGateFailedError
			if errors.As(err, &qgErr) {
				fail(err, clierr.CodeQualityGate, 2, "")
			}
			var incErr *incompleteAssessmentError
			if errors.As(err, &incErr) {
				fail(err, clierr.CodeIncomplete, 3, "")
			}
			fail(err, clierr.CodeExportFailed, 1, "SARIF export error")
		}
		return
	}

	if isExportCEFSubcommand || isExportSTIXSubcommand {
		outFile := exportCEFArgOut
		format := "cef"
		if isExportSTIXSubcommand {
			outFile = exportSTIXArgOut
			format = "stix"
		}
		if outFile == "" && *outFlag != "" {
			outFile = *outFlag
		}
		if err := runExportSIEM(cfg, *projectFlag, outFile, format); err != nil {
			fail(err, clierr.CodeExportFailed, 1, "SIEM export error")
		}
		return
	}

	if isExportFPShareSubcommand {
		outFile := exportFPShareArgOut
		if outFile == "" && *outFlag != "" {
			outFile = *outFlag
		}
		key, keyErr := loadFPShareKey(*fpShareKeyFile)
		if keyErr != nil {
			fail(keyErr, clierr.CodeUsage, 2, "FP-sharing export error")
		}
		if err := runExportFPShare(cfg, *projectFlag, outFile, key); err != nil {
			fail(err, clierr.CodeExportFailed, 1, "FP-sharing export error")
		}
		return
	}

	if isExportBundleSubcommand {
		outDir := exportBundleArgOut
		if outDir == "" {
			outDir = *outFlag
		}
		if strings.TrimSpace(outDir) == "" {
			fail(errors.New("export bundle requires an output directory (kestrel export bundle <dir>)"), clierr.CodeUsage, 2, "Bundle export error")
		}
		if *bundleVerify {
			if err := runVerifyBundle(outDir, *bundleAncestor); err != nil {
				fail(err, clierr.CodeIntegrityFailed, 3, "Bundle verify error")
			}
			return
		}
		projID := *bundleProject
		if projID == "" {
			projID = *projectFlag
		}
		evidence, authErr := loadExportAuthorization(*authorizationReceiptsFlag, effectiveScopeFile, *authorizationTargetFlag)
		if authErr != nil {
			fail(authErr, clierr.CodeAuthorizationInvalid, 5, "Authorization")
		}
		if err := runExportBundle(cfg, projID, outDir, *bundleScrub, *bundleForce, *bundleRedactPoC, *bundleAncestor, evidence); err != nil {
			var conflict *publication.ConflictError
			if errors.As(err, &conflict) {
				fail(err, clierr.CodeIntegrityFailed, 3, "Bundle conflict")
			}
			fail(err, clierr.CodeExportFailed, 1, "Bundle export error")
		}
		return
	}

	if isInitSubcommand || *initFlag {
		engName := initArgName
		if engName == "" && flag.NArg() > 0 {
			engName = flag.Arg(0)
		}
		if engName == "" {
			engName = "Engagement-" + time.Now().UTC().Format("2006-01-02")
		}
		target := *initTargetFlag
		outDir := *initOutFlag
		res, err := initcmd.RunEngagementInit(cfg, initcmd.InitOptions{
			Name:   engName,
			Target: target,
			OutDir: outDir,
			Actor:  "operator",
		})
		if err != nil {
			fail(err, clierr.CodeInitFailed, 2, "Initialization error")
		}

		fmt.Fprintln(os.Stdout, "ENGAGEMENT INITIALIZED SUCCESSFULLY")
		fmt.Fprintln(os.Stdout, strings.Repeat("─", 60))
		fmt.Fprintf(os.Stdout, "  Project ID:       %s\n", res.ProjectID)
		fmt.Fprintf(os.Stdout, "  Project Name:     %s\n", res.ProjectName)
		fmt.Fprintf(os.Stdout, "  Scope File:       %s\n", res.ScopeFile)
		fmt.Fprintf(os.Stdout, "  Checkpoint File:  %s\n", res.CheckpointFile)
		fmt.Fprintf(os.Stdout, "  Audit Head Hash:  %s\n", res.HeadHash)
		fmt.Fprintf(os.Stdout, "  Checkpoint Seal:  %s\n", res.Seal)
		fmt.Fprintln(os.Stdout, strings.Repeat("─", 60))
		fmt.Fprintln(os.Stdout, "  ! Provide audit-checkpoint.json to the client before starting tests.")
		fmt.Fprintln(os.Stdout, "    This anchors the genesis state and proves subsequent logs have not been tampered.")
		return
	}

	if isImportSubcommand || *importFileFlag != "" {
		filePath := importArgFile
		if filePath == "" {
			filePath = *importFileFlag
		}
		projID := *importProjectFlag
		if projID == "" && *projectFlag != "" {
			projID = *projectFlag
		}
		if err := runImportScan(cfg, filePath, *importFormatFlag, projID); err != nil {
			fail(err, clierr.CodeImportFailed, 2, "Import error")
		}
		return
	}

	if isReplaySubcommand || *retestVuln != "" {
		targetVulnID := replayVulnID
		if targetVulnID == "" {
			targetVulnID = *retestVuln
		}
		if err := runRetestVuln(cfg, targetVulnID, *retestTarget); err != nil {
			var retestErr *retestExitError
			if errors.As(err, &retestErr) {
				// The retest already printed its detailed verdict; only the
				// machine-readable mode adds a structured error object.
				code := clierr.CodeRuntime
				if retestErr.exitCode == 1 {
					code = clierr.CodeRetestVulnerable
				}
				if *jsonErrors {
					fail(err, code, retestErr.exitCode, "")
				}
				os.Exit(retestErr.exitCode)
			}
			fail(err, clierr.CodeRuntime, 2, "Retest error")
		}
		return
	}

	if isDiffSubcommand || (*diffBaseFlag != "" && *diffTargetFlag != "") {
		base := diffArgBase
		if base == "" {
			base = *diffBaseFlag
		}
		target := diffArgTarget
		if target == "" {
			target = *diffTargetFlag
		}
		format := strings.ToLower(strings.TrimSpace(*diffFormatFlag))
		outFile := *diffOutFlag
		if outFile == "" && *outFlag != "" {
			outFile = *outFlag
		}
		if err := runDiffScans(cfg, base, target, format, outFile); err != nil {
			var exitErr *diffExitError
			if errors.As(err, &exitErr) {
				if *jsonErrors {
					fail(err, clierr.CodeRuntime, exitErr.code, "")
				}
				os.Exit(exitErr.code)
			}
			fail(err, clierr.CodeRuntime, 2, "Diff error")
		}
		return
	}

	if isFindingStatusSubcommand {
		reason := *findingReasonFlag
		actor := *findingActorFlag
		if err := runFindingStatus(cfg, findingArgID, findingArgStatus, actor, reason); err != nil {
			fail(err, clierr.CodeNotFound, 2, "Finding status error")
		}
		return
	}

	if isVerifySubcommand || *verifyVulnFlag != "" {
		vulnID := verifyArgVulnID
		if vulnID == "" {
			vulnID = *verifyVulnFlag
		}
		if err := runVerifyVuln(cfg, vulnID, *verifyTargetFlag, *verifyRecipeFlag, *verifyOOBStateFlag); err != nil {
			var vErr *verifyExitError
			if errors.As(err, &vErr) {
				if *jsonErrors {
					fail(err, clierr.CodeRuntime, vErr.exitCode, "")
				}
				os.Exit(vErr.exitCode)
			}
			fail(err, clierr.CodeRuntime, 2, "Verify error")
		}
		return
	}

	if *reportShare != "" {
		if err := runReportShare(cfg, *reportShare, *shareTTL, *sharePassphrase, *shareBaseURL); err != nil {
			fail(err, clierr.CodeExportFailed, 1, "Report share error")
		}
		return
	}

	if *httpBootstrap {
		config.ApplyPlainHTTPBootstrap(cfg)
	} else if *httpsBootstrap {
		config.ApplyDevHTTPSBootstrap(cfg)
	}

	port := cfg.Server.Port
	if port <= 0 {
		port = 8080
	}
	scheme := "http"
	if config.MainWebUIUsesHTTPS(&cfg.Server) {
		scheme = "https"
	}
	termout.PrintStartupWebUI(termout.StartupWebUIOptions{
		Scheme:       scheme,
		Host:         cfg.Server.Host,
		Port:         port,
		SelfSigned:   scheme == "https" && cfg.Server.TLSAutoSelfSign,
		HTTPRedirect: scheme == "https" && config.ServerHTTPRedirectEnabled(&cfg.Server),
	})

	// when MCP is enabled and auth_header_value is empty, auto-generate a random key and write back to config
	if err := config.EnsureMCPAuth(cp, cfg); err != nil {
		fmt.Printf("Failed to configure MCP authentication: %v\n", err)
		return
	}
	if cfg.MCP.Enabled {
		config.PrintMCPConfigJSON(cfg.MCP)
	}

	// initialize log
	log := logger.New(cfg.Log.Level, cfg.Log.Output, logger.DiagnosticOptions{
		Dir:           cfg.Log.DiagnosticDir,
		Disabled:      cfg.Log.DiagnosticDisabled,
		RetentionDays: cfg.Log.DiagnosticRetentionDays,
	})
	defer func() { _ = log.Sync() }()

	// logFatal flushes the logger before exiting: a bare log.Fatal skips the
	// deferred Sync above, so the sync is done explicitly here.
	logFatal := func(msg string, err error) {
		log.Error(msg, zap.Error(err))
		_ = log.Sync()
		os.Exit(1)
	}

	if err := configureProcessIsolation(cfg); err != nil {
		logFatal("process isolation initialization failed", err)
	}

	if err := configureToolSandbox(cfg); err != nil {
		logFatal("tool sandbox initialization failed", err)
	}

	probeCtx, probeCancel := context.WithTimeout(context.Background(), 15*time.Second)
	backend, probeErr := processguard.Check(probeCtx)
	probeCancel()
	if probeErr != nil {
		logFatal("process isolation start check failed", probeErr)
	}
	log.Info("task process isolation ready", zap.String("backend", backend))

	// create cancellable root context for graceful shutdown
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// listen for system signals
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	// Authorization gate: the scope guard says where the work may go; a recorded
	// authorization receipt says who allowed it. `-require-authorization` makes
	// a missing/expired/revoked/scope-drifted receipt a hard start-up failure.
	if *requireAuthorizationFlag && strings.TrimSpace(*authorizationReceiptsFlag) == "" {
		fail(errors.New("-require-authorization needs -authorization-receipts <log>"),
			clierr.CodeUsage, 2, "Authorization")
	}
	if strings.TrimSpace(*authorizationReceiptsFlag) != "" {
		authLog, err := authorization.Load(strings.TrimSpace(*authorizationReceiptsFlag))
		if err != nil {
			fail(err, clierr.CodeAuthorizationInvalid, 5, "Authorization")
		}
		scopeDigest, digestErr := digestIfSet(effectiveScopeFile)
		if digestErr != nil {
			fail(digestErr, clierr.CodeAuthorizationInvalid, 5, "Authorization")
		}
		verdict := authorization.CheckAny(authLog, scopeDigest, time.Now())
		if !verdict.OK {
			if *requireAuthorizationFlag {
				fail(errors.New(verdict.Reason), clierr.CodeAuthorizationInvalid, 5, "Authorization")
			}
			fmt.Fprintf(os.Stderr, "Authorization: %s (%s)\n", verdict.Status, verdict.Reason)
		} else {
			fmt.Fprintf(os.Stderr, "Authorization: authorized by %s (receipt %s)\n", verdict.AuthorizedBy, verdict.ReceiptID)
		}
	}

	// create application
	application, err := app.New(cfg, log, cp)
	if err != nil {
		logFatal("application initialization failed", err)
	}

	if isDemoSubcommand || *demoFlag {
		baseURL := fmt.Sprintf("%s://%s:%d", scheme, cfg.Server.Host, port)
		if cfg.Server.Host == "" || cfg.Server.Host == "0.0.0.0" {
			baseURL = fmt.Sprintf("%s://localhost:%d", scheme, port)
		}
		demoDetails, err := demo.SeedDemoProject(application.DB(), application.Auth().JWTSecret(), baseURL)
		if err != nil {
			log.Warn("failed to fully seed demo project", zap.Error(err))
		} else {
			fmt.Println("\n" + strings.Repeat("=", 75))
			fmt.Println("              KESTREL AUTOMATED PENTEST — DEMO MODE READY")
			fmt.Println(strings.Repeat("=", 75))
			fmt.Printf("  Target Target:     %s (OWASP Juice Shop)\n", demoDetails.TargetURL)
			fmt.Printf("  Direct Web UI:     %s\n", demoDetails.DirectLoginURL)
			fmt.Printf("  Admin Credentials: %s / %s\n", demoDetails.AdminUsername, demoDetails.AdminPassword)
			fmt.Printf("  Report Permalink:  %s\n", demoDetails.ShareURL)
			fmt.Printf("  Live Status Badge: %s\n", demoDetails.BadgeURL)
			fmt.Println(strings.Repeat("=", 75))
			fmt.Printf("  Server listening on %s. Explore the seeded findings in the UI!\n", baseURL)
			fmt.Println(strings.Repeat("=", 75) + "\n")
		}
	}

	// listen for signals in background
	go func() {
		sig := <-sigCh
		log.Info("received system signal, starting graceful shutdown: " + sig.String())
		cancel()
	}()

	// start server (passing context for graceful shutdown support)
	if err := application.RunWithContext(ctx); err != nil {
		// shutdown caused by context cancellation is not treated as an error
		if ctx.Err() != nil {
			log.Info("server gracefully shut down")
		} else {
			logFatal("server startup failed", err)
		}
	}
	application.Shutdown()
}

func runResetAdminPassword(cfg *config.Config) error {
	dbPath := strings.TrimSpace(cfg.Database.Path)
	if dbPath == "" {
		dbPath = "data/conversations.db"
	}
	if _, err := os.Stat(dbPath); err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("database does not exist: %s; start the service once to initialize it first", dbPath)
		}
		return err
	}

	fmt.Println("Reset built-in admin password")
	fmt.Println()

	password, err := readHiddenPassword("New admin password: ")
	if err != nil {
		return err
	}
	password = strings.TrimSpace(password)
	if len(password) < 8 {
		return fmt.Errorf("new password must be at least 8 characters")
	}
	confirm, err := readHiddenPassword("Confirm new password: ")
	if err != nil {
		return err
	}
	if password != strings.TrimSpace(confirm) {
		return fmt.Errorf("passwords do not match")
	}

	hash, err := security.HashPassword(password)
	if err != nil {
		return err
	}

	db, err := database.NewDB(dbPath, zap.NewNop())
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()

	admin, err := db.GetRBACUserByUsername("admin")
	if err != nil {
		return fmt.Errorf("built-in admin account was not found; start the service once to initialize it first: %w", err)
	}
	if !admin.IsBuiltin {
		return fmt.Errorf("admin account is not built in; refusing to reset it")
	}
	if err := db.UpdateRBACAdminPassword(hash); err != nil {
		return err
	}
	if err := db.SetRevocationCutoff(time.Now().UTC()); err != nil {
		return fmt.Errorf("failed to revoke existing login sessions: %w", err)
	}

	fmt.Println()
	fmt.Println("Admin password has been reset.")
	fmt.Println("All existing login sessions have been revoked.")
	return nil
}

func runAuditCheckpoint(cfg *config.Config, outFile string) error {
	dbPath := strings.TrimSpace(cfg.Database.Path)
	if dbPath == "" {
		dbPath = "data/conversations.db"
	}
	db, err := database.NewDB(dbPath, zap.NewNop())
	if err != nil {
		return fmt.Errorf("failed to open database: %w", err)
	}
	defer db.Close()

	cp, err := db.CreateAuditCheckpoint()
	if err != nil {
		return fmt.Errorf("audit checkpoint creation failed: %w", err)
	}

	data, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to encode checkpoint: %w", err)
	}

	if outFile != "" {
		if err := atomicfile.WriteFile(outFile, data, 0o644); err != nil {
			return fmt.Errorf("failed to write audit checkpoint to %s: %w", outFile, err)
		}
		fmt.Fprintf(os.Stdout, "SUCCESS: Created audit checkpoint for head %s (%d records) -> %s\n", cp.HeadHash, cp.ChainedCount, outFile)
	} else {
		fmt.Println(string(data))
	}
	return nil
}

func runAuditVerify(cfg *config.Config, anchorFile string) error {
	dbPath := strings.TrimSpace(cfg.Database.Path)
	if dbPath == "" {
		dbPath = "data/conversations.db"
	}
	db, err := database.NewDB(dbPath, zap.NewNop())
	if err != nil {
		return fmt.Errorf("failed to open database: %w", err)
	}
	defer db.Close()

	// Provenance signatures, when configured, are verified independently of the
	// chain (and of any external anchor): they prove each signed write was made
	// by the holder of that identity's key, which the unkeyed chain cannot.
	if cfg.Audit.ProvenanceEnabled() {
		keyring, err := provenance.LoadKeyring(cfg.Audit.ProvenanceKeyringPath())
		if err != nil {
			return fmt.Errorf("failed to load audit provenance keyring: %w", err)
		}
		signed, unsigned, err := db.VerifyAuditLogProvenance(keyring)
		if err != nil {
			return fmt.Errorf("audit provenance verification failed: %w", err)
		}
		fmt.Fprintf(os.Stdout, "SUCCESS: Audit provenance verified (%d signed, %d unsigned writes)\n", signed, unsigned)
	}

	if anchorFile != "" {
		content, err := os.ReadFile(anchorFile)
		if err != nil {
			return fmt.Errorf("failed to read external checkpoint file %s: %w", anchorFile, err)
		}
		var cp database.AuditCheckpoint
		if err := json.Unmarshal(content, &cp); err != nil {
			return fmt.Errorf("failed to parse checkpoint file %s: %w", anchorFile, err)
		}
		valid, err := db.VerifyAuditCheckpoint(&cp)
		if err != nil || !valid {
			return fmt.Errorf("audit verification against external anchor failed: %w", err)
		}
		fmt.Fprintf(os.Stdout, "SUCCESS: Audit log chain verified against external anchor %s (checkpoint head=%s, verified=%d records)\n", anchorFile, cp.HeadHash, cp.ChainedCount)
		return nil
	}

	valid, err := db.VerifyAuditLogChain()
	if err != nil || !valid {
		return fmt.Errorf("audit chain integrity verification failed: %w", err)
	}
	fmt.Println("SUCCESS: Audit log chain verified (internal consistency and pinned head valid)")
	return nil
}

func runImportScan(cfg *config.Config, filePath, format, projectID string) error {
	filePath = strings.TrimSpace(filePath)
	if filePath == "" {
		return errors.New("import file path is required")
	}
	data, err := os.ReadFile(filePath)
	if err != nil {
		return fmt.Errorf("failed to read import file %s: %w", filePath, err)
	}

	dbPath := strings.TrimSpace(cfg.Database.Path)
	if dbPath == "" {
		dbPath = "data/conversations.db"
	}
	db, err := database.NewDB(dbPath, zap.NewNop())
	if err != nil {
		return fmt.Errorf("failed to open database: %w", err)
	}
	defer db.Close()

	res, err := importer.ImportData(db, data, format, projectID, "cli-operator")
	if err != nil {
		return err
	}

	fmt.Fprintf(os.Stdout, "SUCCESS: Imported %s scan from %s\n", res.Format, filePath)
	fmt.Fprintf(os.Stdout, "  Assets: %d created, %d updated, %d skipped\n", res.AssetsCreated, res.AssetsUpdated, res.AssetsSkipped)
	fmt.Fprintf(os.Stdout, "  Vulnerabilities: %d created, %d skipped\n", res.VulnsCreated, res.VulnsSkipped)
	if len(res.Errors) > 0 {
		fmt.Fprintf(os.Stderr, "  Warnings/Errors (%d):\n", len(res.Errors))
		for _, e := range res.Errors {
			fmt.Fprintf(os.Stderr, "    - %s\n", e)
		}
	}
	return nil
}

type diffExitError struct {
	msg  string
	code int
}

func (e *diffExitError) Error() string {
	return e.msg
}

func runDiffScans(cfg *config.Config, baseInput, targetInput, format, outFile string) error {
	baseInput = strings.TrimSpace(baseInput)
	targetInput = strings.TrimSpace(targetInput)
	if baseInput == "" || targetInput == "" {
		return errors.New("both baseline and target scan/project identifiers are required for diff (e.g. kestrel diff scan1.xml scan2.xml)")
	}

	dbPath := strings.TrimSpace(cfg.Database.Path)
	if dbPath == "" {
		dbPath = "data/conversations.db"
	}
	db, _ := database.NewDB(dbPath, zap.NewNop())
	if db != nil {
		defer db.Close()
	}

	baseVulns, baseLabel, err := loadVulnsFromInput(db, baseInput)
	if err != nil {
		return fmt.Errorf("failed to load baseline %q: %w", baseInput, err)
	}
	targetVulns, targetLabel, err := loadVulnsFromInput(db, targetInput)
	if err != nil {
		return fmt.Errorf("failed to load target %q: %w", targetInput, err)
	}

	res := diff.ComputeDiff(baseVulns, targetVulns, baseLabel, targetLabel)

	var outputContent string
	switch format {
	case "json":
		b, err := diff.RenderJSON(res)
		if err != nil {
			return err
		}
		outputContent = string(b)
	case "markdown", "md":
		outputContent = diff.RenderMarkdown(res)
	default:
		outputContent = diff.RenderCLI(res)
	}

	if outFile != "" {
		if err := atomicfile.WriteFile(outFile, []byte(outputContent), 0o644); err != nil {
			return fmt.Errorf("failed to write diff output to %s: %w", outFile, err)
		}
		fmt.Fprintf(os.Stdout, "SUCCESS: Wrote run diff report to %s\n", outFile)
	} else {
		fmt.Fprint(os.Stdout, outputContent)
	}

	if res.Summary.RegressedCount > 0 {
		return &diffExitError{
			msg:  fmt.Sprintf("scan diff detected %d regressed finding(s)", res.Summary.RegressedCount),
			code: 1,
		}
	}
	return nil
}

func loadVulnsFromInput(db *database.DB, input string) ([]*database.Vulnerability, string, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return nil, "", errors.New("empty scan/project identifier")
	}

	// 1. Check if input is a local file
	if info, err := os.Stat(input); err == nil && !info.IsDir() {
		data, err := os.ReadFile(input)
		if err != nil {
			return nil, input, fmt.Errorf("read file %s: %w", input, err)
		}
		fmtStr := importer.DetectFormat(data)
		var vulns []*database.Vulnerability
		switch fmtStr {
		case importer.FormatNuclei:
			_, vulns, err = importer.ParseNuclei(data, "")
		case importer.FormatBurp:
			_, vulns, err = importer.ParseBurp(data, "")
		case importer.FormatNmap:
			_, vulns, err = importer.ParseNmap(data, "")
		default:
			return nil, input, fmt.Errorf("unrecognized scan format in file %s (supported: nuclei, burp, nmap)", input)
		}
		return vulns, filepath.Base(input), err
	}

	// 2. Otherwise query database by project ID or name
	if db == nil {
		return nil, input, fmt.Errorf("database required to query project %q", input)
	}
	vulns, err := db.ListVulnerabilities(1000, 0, database.VulnerabilityListFilter{ProjectID: input})
	if err != nil {
		return nil, input, fmt.Errorf("failed to query vulnerabilities for project %q: %w", input, err)
	}
	label := input
	if p, err := db.GetProject(input); err == nil && p != nil && p.Name != "" {
		label = p.Name
	}
	return vulns, label, nil
}

func runFindingStatus(cfg *config.Config, vulnID, newStatus, actor, reason string) error {
	vulnID = strings.TrimSpace(vulnID)
	newStatus = strings.TrimSpace(newStatus)
	if vulnID == "" || newStatus == "" {
		return errors.New("both finding ID and target status are required (e.g. kestrel finding status <id> <status>)")
	}

	dbPath := strings.TrimSpace(cfg.Database.Path)
	if dbPath == "" {
		dbPath = "data/conversations.db"
	}
	db, err := database.NewDB(dbPath, zap.NewNop())
	if err != nil {
		return fmt.Errorf("failed to open database: %w", err)
	}
	defer db.Close()

	if err := db.TransitionVulnerabilityStatus(vulnID, newStatus, actor, reason); err != nil {
		return err
	}
	fmt.Fprintf(os.Stdout, "SUCCESS: Finding %s status transitioned to %q (actor: %s, audited)\n", vulnID, newStatus, actor)
	return nil
}

func readHiddenPassword(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	password, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	return string(password), nil
}

func configureProcessIsolation(cfg *config.Config) error {
	return processguard.Configure(hardened.ProcessIsolationOptions(cfg.Security.ProcessIsolation))
}

func configureToolSandbox(cfg *config.Config) error {
	return toolsandbox.Configure(hardened.SandboxPolicy(cfg.Security.Sandbox))
}

// checkHardenedFlagConflicts refuses command-line flags that would weaken the
// hardened egress boundary.
func checkHardenedFlagConflicts(cfg *config.Config, allowIMDS bool, scopeExempt string) error {
	if !hardened.Enabled(cfg) {
		return nil
	}
	if allowIMDS {
		return errors.New("-allow-imds conflicts with security.hardened.enabled: true (cloud metadata access is forbidden in hardened mode)")
	}
	if strings.TrimSpace(scopeExempt) != "" {
		return errors.New("-scope-exempt conflicts with security.hardened.enabled: true (extra host exemptions weaken the enforced egress scope)")
	}
	return nil
}

// validateHardenedConfig enforces the hardened profile's static prerequisites
// (required process isolation with a delegated root, required sandbox with
// filesystem confinement and network denial, and a fail-closed scope document).
// Host capability checks run in Configure and the process-isolation probe.
func validateHardenedConfig(cfg *config.Config, scopeFile string) error {
	if !hardened.Enabled(cfg) {
		return nil
	}
	res := hardened.Evaluate(context.Background(), cfg, scopeFile, hardened.Probes{
		CheckProcessIsolation: func(context.Context, processguard.Options) (string, error) {
			return "checked at start-up", nil
		},
		CheckSandbox: func(toolsandbox.Policy) (string, error) {
			return "checked at start-up", nil
		},
	})
	return hardened.IssueError(res.Issues)
}

type qualityGateFailedError struct {
	threshold string
}

func (e *qualityGateFailedError) Error() string {
	return fmt.Sprintf("quality gate failed: detected vulnerabilities with severity >= %s", e.threshold)
}

// incompleteAssessmentError signals that a run did not fully complete. It maps to
// exit code 3 so CI can distinguish "assessed and clean" from "not fully assessed".
type incompleteAssessmentError struct {
	summary string
}

func (e *incompleteAssessmentError) Error() string {
	return fmt.Sprintf("assessment incomplete (exit 3): %s", e.summary)
}

type retestExitError struct {
	exitCode int
}

func (e *retestExitError) Error() string {
	return fmt.Sprintf("retest completed with exit code %d", e.exitCode)
}

func runCost(cfg *config.Config, projectID, conversationID string, asJSON bool) error {
	dbPath := strings.TrimSpace(cfg.Database.Path)
	if dbPath == "" {
		dbPath = "data/conversations.db"
	}
	if dir := filepath.Dir(dbPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("failed to create database directory: %w", err)
		}
	}
	db, err := database.NewDB(dbPath, zap.NewNop())
	if err != nil {
		return fmt.Errorf("failed to open database: %w", err)
	}
	defer db.Close()

	filter := database.ModelTokenUsageFilter{
		ProjectID:      strings.TrimSpace(projectID),
		ConversationID: strings.TrimSpace(conversationID),
		Access:         database.RBACListAccess{Scope: database.RBACScopeAll},
	}
	totals, err := db.ModelTokenUsageByModelTotals(filter)
	if err != nil {
		return fmt.Errorf("failed to read recorded usage: %w", err)
	}
	if len(totals) == 0 {
		fmt.Fprintln(os.Stderr, "No recorded model usage for the selected scope.")
		return nil
	}

	rows := make([]pricing.Row, 0, len(totals))
	for _, t := range totals {
		rows = append(rows, pricing.Row{
			Model:            t.Key,
			PromptTokens:     t.PromptTokens,
			CompletionTokens: t.CompletionTokens,
			CachedTokens:     t.CachedTokens,
		})
	}
	table := pricing.FromConfig(cfg.Pricing)
	est := table.Estimate(rows)

	if asJSON {
		out, err := json.MarshalIndent(est, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(out))
		return nil
	}

	tokensByModel := make(map[string]database.ModelTokenUsageBreakdown, len(totals))
	for _, t := range totals {
		tokensByModel[t.Key] = t
	}

	scope := "all recorded usage"
	switch {
	case conversationID != "":
		scope = "run " + conversationID
	case projectID != "":
		scope = "project " + projectID
	}
	fmt.Printf("Cost estimate (%s) — %s\n", est.Currency, scope)
	for _, m := range est.ByModel {
		label := "priced"
		if !m.Priced {
			label = "unpriced"
		}
		t := tokensByModel[m.Model]
		fmt.Printf("  %-32s %12.6f %s  (%d prompt / %d completion / %d cached)\n",
			m.Model, m.Cost, label, t.PromptTokens, t.CompletionTokens, t.CachedTokens)
	}
	fmt.Printf("Total priced cost: %.6f %s\n", est.Total, est.Currency)
	if len(est.UnpricedModels) > 0 {
		fmt.Printf("Unpriced (excluded from total): %s\n", strings.Join(est.UnpricedModels, ", "))
	}
	if !est.Priced {
		fmt.Println("No pricing rates matched; add pricing.rates to the config to estimate cost.")
	}
	return nil
}

// loadExportAuthorization resolves the receipt that governs an exported
// artifact from the -authorization-receipts log. No log means no evidence, which
// is honest: the export simply carries no authorization block.
func loadExportAuthorization(receiptsPath, scopeFile, targetsCSV string) (*report.AuthorizationEvidence, error) {
	var targets []string
	for _, t := range strings.Split(targetsCSV, ",") {
		if s := strings.TrimSpace(t); s != "" {
			targets = append(targets, s)
		}
	}
	return loadAuthorizationEvidence(receiptsPath, scopeFile, targets)
}

func runExportReport(cfg *config.Config, projectID, outFile string, evidence *report.AuthorizationEvidence) error {
	dbPath := strings.TrimSpace(cfg.Database.Path)
	if dbPath == "" {
		dbPath = "data/conversations.db"
	}
	if dir := filepath.Dir(dbPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("failed to create database directory: %w", err)
		}
	}

	db, err := database.NewDB(dbPath, zap.NewNop())
	if err != nil {
		return fmt.Errorf("failed to open database: %w", err)
	}
	defer db.Close()

	var proj *database.Project
	if strings.TrimSpace(projectID) != "" {
		var projErr error
		proj, projErr = db.GetProject(strings.TrimSpace(projectID))
		if projErr != nil {
			return fmt.Errorf("project %q not found: %w", projectID, projErr)
		}
	}

	filter := database.VulnerabilityListFilter{
		ProjectID: strings.TrimSpace(projectID),
	}
	access := database.RBACListAccess{Scope: database.RBACScopeAll}

	set, err := findings.Load(db, filter, access)
	if err != nil {
		return fmt.Errorf("failed to load findings: %w", err)
	}
	vulns := set.Items
	reportFindingValidation(os.Stderr, set)

	execs, err := db.GetToolExecutionsForProject(strings.TrimSpace(projectID), 200)
	if err != nil {
		return fmt.Errorf("failed to load tool executions: %w", err)
	}
	decisions, err := db.ListDecisions(database.DecisionLogFilter{ProjectID: strings.TrimSpace(projectID)}, 500, 0)
	if err != nil {
		return fmt.Errorf("failed to load decision log: %w", err)
	}
	verdicts, err := db.VerificationMap(strings.TrimSpace(projectID))
	if err != nil {
		return fmt.Errorf("failed to load verification state: %w", err)
	}
	testObjects, err := db.ListTestObjects(database.TestObjectFilter{ProjectID: strings.TrimSpace(projectID)}, 500, 0)
	if err != nil {
		return fmt.Errorf("failed to load test objects: %w", err)
	}
	var testCoverage []*testcoverage.Entry
	if strings.TrimSpace(projectID) != "" {
		testCoverage, err = db.ListTestCoverageEntries(strings.TrimSpace(projectID), testcoverage.Filter{})
		if err != nil {
			return fmt.Errorf("failed to load test coverage ledger: %w", err)
		}
	}

	mdContent := report.RenderMarkdownReport(report.MarkdownReportOptions{
		Project:        proj,
		Vulns:          vulns,
		ToolExecutions: execs,
		GeneratedAt:    time.Now().UTC(),
		Assessment:     report.BuildAssessment(execs),
		Coverage:       report.BuildCoverage(execs),
		Decisions:      decisions,
		TestObjects:    testObjects,
		TestCoverage:   testCoverage,
		Verdicts:       verdicts,
		Reliability:    modeltier.FromConfig(cfg.FindingReliability),
		Relevance:      decay.FromConfig(cfg.FindingRelevance),
		Scoring:        triage.FromConfig(cfg.FindingScoring),
		Authorization:  evidence,
	})

	if outFile != "" {
		if err := atomicfile.WriteFile(outFile, []byte(mdContent), 0o644); err != nil {
			return fmt.Errorf("failed to write report output to %s: %w", outFile, err)
		}
		fmt.Fprintf(os.Stderr, "Exported assessment report (%d findings, %d tool executions) to %s\n", len(vulns), len(execs), outFile)
	} else {
		fmt.Print(mdContent)
	}
	return nil
}

// runExportJSON writes the canonical report document (internal/report
// document.go) as versioned, deterministic JSON. It is the artifact every other
// renderer is derived from, so a consumer can attach this file to a ticket or
// feed it to a downstream tool without parsing a presentation format — and can
// trust that the Markdown, SARIF, HTML and PDF reports for the same state carry
// exactly these facts.
func runExportJSON(cfg *config.Config, projectID, outFile string, redactPoC bool, evidence *report.AuthorizationEvidence) error {
	dbPath := strings.TrimSpace(cfg.Database.Path)
	if dbPath == "" {
		dbPath = "data/conversations.db"
	}
	if dir := filepath.Dir(dbPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("failed to create database directory: %w", err)
		}
	}

	db, err := database.NewDB(dbPath, zap.NewNop())
	if err != nil {
		return fmt.Errorf("failed to open database: %w", err)
	}
	defer db.Close()

	var proj *database.Project
	if strings.TrimSpace(projectID) != "" {
		proj, err = db.GetProject(strings.TrimSpace(projectID))
		if err != nil {
			return fmt.Errorf("project %q not found: %w", projectID, err)
		}
	}

	filter := database.VulnerabilityListFilter{ProjectID: strings.TrimSpace(projectID)}
	access := database.RBACListAccess{Scope: database.RBACScopeAll}
	set, err := findings.Load(db, filter, access)
	if err != nil {
		return fmt.Errorf("failed to load findings: %w", err)
	}
	vulns := set.Items
	reportFindingValidation(os.Stderr, set)

	execs, err := db.GetToolExecutionsForProject(strings.TrimSpace(projectID), 0)
	if err != nil {
		return fmt.Errorf("failed to load tool executions: %w", err)
	}
	decisions, err := db.ListDecisions(database.DecisionLogFilter{ProjectID: strings.TrimSpace(projectID)}, 500, 0)
	if err != nil {
		return fmt.Errorf("failed to load decision log: %w", err)
	}
	verdicts, err := db.VerificationMap(strings.TrimSpace(projectID))
	if err != nil {
		return fmt.Errorf("failed to load verification state: %w", err)
	}
	suppressions, err := db.SuppressionMap(strings.TrimSpace(projectID))
	if err != nil {
		return fmt.Errorf("failed to load finding suppressions: %w", err)
	}
	testObjects, err := db.ListTestObjects(database.TestObjectFilter{ProjectID: strings.TrimSpace(projectID)}, 500, 0)
	if err != nil {
		return fmt.Errorf("failed to load test objects: %w", err)
	}
	evidenceMap, err := db.EvidenceByVulnerability(strings.TrimSpace(projectID))
	if err != nil {
		return fmt.Errorf("failed to load finding evidence: %w", err)
	}
	var testCoverage []*testcoverage.Entry
	if strings.TrimSpace(projectID) != "" {
		testCoverage, err = db.ListTestCoverageEntries(strings.TrimSpace(projectID), testcoverage.Filter{})
		if err != nil {
			return fmt.Errorf("failed to load test coverage ledger: %w", err)
		}
	}

	now := time.Now().UTC()
	doc := report.BuildDocument(report.BuildInput{
		Project:             proj,
		Vulns:               vulns,
		ToolExecutions:      execs,
		Decisions:           decisions,
		TestObjects:         testObjects,
		Authorization:       evidence,
		Assessment:          report.BuildAssessment(execs),
		Coverage:            report.BuildCoverage(execs),
		Verdicts:            verdicts,
		Suppressions:        suppressions,
		Evidence:            evidenceMap,
		TestCoverageEntries: testCoverage,
		Reliability:         modeltier.FromConfig(cfg.FindingReliability),
		Relevance:           decay.FromConfig(cfg.FindingRelevance),
		Scoring:             triage.FromConfig(cfg.FindingScoring),
		RedactPoC:           redactPoC,
		GeneratedAt:         now,
		StartTime:           now,
		CommandLine:         strings.Join(os.Args, " "),
	})

	data, err := report.MarshalDocument(doc, report.MarshalOptions{Pretty: true})
	if err != nil {
		return fmt.Errorf("failed to encode canonical report: %w", err)
	}

	if outFile != "" {
		if err := atomicfile.WriteFile(outFile, append(data, '\n'), 0o644); err != nil {
			return fmt.Errorf("failed to write report JSON to %s: %w", outFile, err)
		}
		fmt.Fprintf(os.Stderr, "Exported canonical report JSON (%s, %d findings) to %s\n", doc.SchemaVersion, doc.Summary.Total, outFile)
		return nil
	}
	fmt.Println(string(data))
	return nil
}

// runExportPDF renders the printable PDF deliverable. It loads the same
// fail-closed finding set as the Markdown report and lays it out with
// internal/pdfreport, which is a pure function of the findings and the clock
// it is handed.
func runExportPDF(cfg *config.Config, projectID, outFile string, evidence *report.AuthorizationEvidence) error {
	dbPath := strings.TrimSpace(cfg.Database.Path)
	if dbPath == "" {
		dbPath = "data/conversations.db"
	}
	if dir := filepath.Dir(dbPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("failed to create database directory: %w", err)
		}
	}

	db, err := database.NewDB(dbPath, zap.NewNop())
	if err != nil {
		return fmt.Errorf("failed to open database: %w", err)
	}
	defer db.Close()

	var proj *database.Project
	if strings.TrimSpace(projectID) != "" {
		p, projErr := db.GetProject(strings.TrimSpace(projectID))
		if projErr != nil {
			return fmt.Errorf("project %q not found: %w", projectID, projErr)
		}
		proj = p
	}

	filter := database.VulnerabilityListFilter{ProjectID: strings.TrimSpace(projectID)}
	access := database.RBACListAccess{Scope: database.RBACScopeAll}
	set, err := findings.Load(db, filter, access)
	if err != nil {
		return fmt.Errorf("failed to load findings: %w", err)
	}
	vulns := set.Items
	reportFindingValidation(os.Stderr, set)

	verdicts, err := db.VerificationMap(strings.TrimSpace(projectID))
	if err != nil {
		return fmt.Errorf("failed to load verification state: %w", err)
	}

	// The printable deliverable is a rendering of the same canonical document
	// the Markdown, SARIF and HTML artifacts read, so its severity counts and
	// per-finding verdicts cannot drift from theirs.
	doc := report.BuildDocument(report.BuildInput{
		Project:     proj,
		Vulns:       vulns,
		Verdicts:    verdicts,
		GeneratedAt: time.Now().UTC(),
	})

	summary := pdfSummary(doc.Summary)
	if line := pdfAuthorizationLine(evidence); line != "" {
		summary = append(summary, line)
	}

	pdfBytes := pdfreport.Render(pdfreport.Options{
		Title:       "Security Assessment Report",
		Project:     strings.TrimSpace(doc.Project.Name),
		GeneratedAt: doc.GeneratedAt,
		Summary:     summary,
		Findings:    pdfFindings(doc.Findings),
	})

	if outFile != "" {
		if err := atomicfile.WriteFile(outFile, pdfBytes, 0o644); err != nil {
			return fmt.Errorf("failed to write PDF output to %s: %w", outFile, err)
		}
		fmt.Fprintf(os.Stderr, "Exported PDF assessment report (%d findings, %d bytes) to %s\n", len(vulns), len(pdfBytes), outFile)
		return nil
	}
	if _, err := os.Stdout.Write(pdfBytes); err != nil {
		return fmt.Errorf("failed to write PDF to stdout: %w", err)
	}
	return nil
}

// pdfSummary renders the canonical document's severity summary as printable
// lines. It reads the document's counts rather than re-counting, so the PDF
// cover page agrees with every other format's header.
func pdfSummary(summary report.ReportSummary) []string {
	lines := []string{fmt.Sprintf("Total: %d", summary.Total)}
	add := func(label string, n int) {
		if n > 0 {
			lines = append(lines, fmt.Sprintf("%s: %d", label, n))
		}
	}
	add("Critical", summary.Critical)
	add("High", summary.High)
	add("Medium", summary.Medium)
	add("Low", summary.Low)
	add("Info", summary.Info)
	add("Unrated", summary.Unrated)
	return lines
}

// pdfFindings composes one printable block per canonical finding from the
// finding's own recorded fields. Evidence is bounded so a huge payload cannot
// bloat the deliverable; the full evidence stays in the bundle.
func pdfFindings(findings []report.Finding) []pdfreport.Finding {
	out := make([]pdfreport.Finding, 0, len(findings))
	for _, f := range findings {
		v := f.Vuln
		if v == nil {
			continue
		}
		var lines []string
		if d := strings.TrimSpace(v.Description); d != "" {
			lines = append(lines, d)
		}
		if e := strings.TrimSpace(v.Evidence); e != "" {
			lines = append(lines, "Evidence: "+truncateRunes(e, 1200))
		}
		if r := strings.TrimSpace(v.Recommendation); r != "" {
			lines = append(lines, "Remediation: "+r)
		}
		if verdict := strings.TrimSpace(f.Verdict); verdict != "" {
			lines = append(lines, "Verification: "+verdict)
		}
		out = append(out, pdfreport.Finding{
			Title:    v.Title,
			Severity: v.Severity,
			Status:   v.Status,
			Target:   v.Target,
			Lines:    lines,
		})
	}
	return out
}

// pdfAuthorizationLine summarizes the governing authorization receipt for the
// printable report. The full receipt remains in the Markdown report and bundle.
func pdfAuthorizationLine(evidence *report.AuthorizationEvidence) string {
	if evidence == nil || evidence.Receipt == nil {
		return ""
	}
	status := strings.TrimSpace(string(evidence.Verdict.Status))
	if status == "" {
		status = "unknown"
	}
	mark := "not valid"
	if evidence.Verdict.OK {
		mark = "valid"
	}
	return fmt.Sprintf("Authorization: %s (%s) - %s; receipt %s authorized by %s",
		mark, status, evidence.Verdict.Reason, evidence.Receipt.ID, evidence.Receipt.AuthorizedBy)
}

// truncateRunes returns s cut to at most n runes, marking an elision.
func truncateRunes(s string, n int) string {
	if n <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= n {
		return s
	}
	return strings.TrimRight(string(runes[:n]), " ") + "..."
}

func runExportSarif(cfg *config.Config, projectID, outFile, failOn string, seedFixture, requireComplete, verifiedOnly, redactPoC, ignoreStale bool, evidence *report.AuthorizationEvidence) error {
	dbPath := strings.TrimSpace(cfg.Database.Path)
	if dbPath == "" {
		dbPath = "data/conversations.db"
	}
	if dir := filepath.Dir(dbPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("failed to create database directory: %w", err)
		}
	}

	db, err := database.NewDB(dbPath, zap.NewNop())
	if err != nil {
		return fmt.Errorf("failed to open database: %w", err)
	}
	defer db.Close()

	if seedFixture {
		sampleVuln := &database.Vulnerability{
			ID:             "kestrel-fixture-1",
			Title:          "Sample Security Finding (CI Verification Fixture)",
			Description:    "Automated SARIF pipeline verification fixture generated during CI scan.",
			Severity:       "low",
			Status:         "confirmed",
			Type:           "CWE-200",
			Target:         "internal/app/app.go:1",
			Evidence:       "Automated CI validation test evidence",
			Recommendation: "Verify CI export pipeline integrity",
			CreatedAt:      time.Now(),
			UpdatedAt:      time.Now(),
		}
		_, _ = db.CreateVulnerability(sampleVuln)
	}

	filter := database.VulnerabilityListFilter{
		ProjectID: strings.TrimSpace(projectID),
	}
	access := database.RBACListAccess{Scope: database.RBACScopeAll}

	set, err := findings.Load(db, filter, access)
	if err != nil {
		return fmt.Errorf("failed to load findings: %w", err)
	}
	vulns := set.Items
	reportFindingValidation(os.Stderr, set)
	if failOn != "" && set.InvalidCount() > 0 {
		// Fail closed: a gate that cannot validate its input must not pass. An
		// invalid finding may be the very finding that should fail the build, and
		// silently ignoring it would launder a failure into a green build.
		return fmt.Errorf("refusing to gate on findings that failed validation (%d: %s); fix the findings or export without -sarif-fail-on",
			set.InvalidCount(), set.Summary())
	}
	// The reference instant for staleness and the policy that defines it. When
	// the operator asks to ignore stale evidence but decay is off, the request
	// cannot be honored — say so rather than pass a build under a policy that
	// was never applied.
	relevancePolicy := decay.FromConfig(cfg.FindingRelevance)
	gateNow := time.Now().UTC()
	if ignoreStale && failOn != "" {
		if !relevancePolicy.Enabled {
			return fmt.Errorf("cannot honor -sarif-ignore-stale: finding_relevance is disabled; enable it or drop the flag")
		}
		if relevancePolicy.StaleAfter <= 0 {
			return fmt.Errorf("cannot honor -sarif-ignore-stale: finding_relevance.stale_after_days is not a positive threshold; set it or drop the flag")
		}
	}
	// Coverage and completeness are derived from recorded execution state, so an
	// empty findings list can never be silently exported as a clean run.
	execs, err := db.GetToolExecutionsForProject(strings.TrimSpace(projectID), 0)
	if err != nil {
		return fmt.Errorf("failed to load tool executions for assessment: %w", err)
	}
	assessment := report.BuildAssessment(execs)
	coverage := report.BuildCoverage(execs)

	// Known false positives are still reported but marked suppressed (SARIF
	// suppressions) so they neither regenerate alerts nor trip the CI gate.
	suppressions, err := db.SuppressionMap(strings.TrimSpace(projectID))
	if err != nil {
		return fmt.Errorf("failed to load finding suppressions: %w", err)
	}

	verdicts, err := db.VerificationMap(strings.TrimSpace(projectID))
	if err != nil {
		return fmt.Errorf("failed to load verification verdicts: %w", err)
	}

	sarifData, err := report.ToJSONReport(vulns, report.RunOptions{
		Assessment:    assessment,
		Coverage:      coverage,
		CommandLine:   strings.Join(os.Args, " "),
		StartTime:     time.Now().UTC(),
		Suppressions:  suppressions,
		Verdicts:      verdicts,
		VerifiedOnly:  verifiedOnly,
		RedactPoC:     redactPoC,
		Reliability:   modeltier.FromConfig(cfg.FindingReliability),
		Relevance:     decay.FromConfig(cfg.FindingRelevance),
		Scoring:       triage.FromConfig(cfg.FindingScoring),
		Authorization: evidence,
	}, true)
	if err != nil {
		return fmt.Errorf("failed to generate SARIF: %w", err)
	}

	if outFile != "" {
		if err := atomicfile.WriteFile(outFile, sarifData, 0o644); err != nil {
			return fmt.Errorf("failed to write SARIF output to %s: %w", outFile, err)
		}
		fmt.Fprintf(os.Stderr, "Exported %d vulnerabilities to SARIF: %s\n", len(vulns), outFile)
	} else {
		fmt.Println(string(sarifData))
	}

	if failOn != "" {
		thresholdMet := false
		for _, v := range vulns {
			if strings.HasPrefix(v.ID, "kestrel-fixture-") {
				continue // do not trip CI quality gate on seeded test validation fixture
			}
			// Suppressed findings (acknowledged false positives) are still
			// reported, but they must not gate CI.
			if _, suppressed := suppressions[report.FindingFingerprint(v)]; suppressed {
				continue
			}
			// "No exploit, no report": under the verified-only policy only a
			// finding the non-LLM oracle proved may fail the build. Unproven
			// results stay in the report (labeled analysisOnly) but do not gate.
			if verifiedOnly && verdicts[v.ID] != "verified" {
				continue
			}
			// Stale evidence: only an explicit operator policy lets age stop a
			// finding gating the build. The finding is still exported above and
			// flagged stale in the SARIF, so this is a deliberate gate choice,
			// never a silent drop.
			if ignoreStale && relevancePolicy.IsStale(decay.Since(v.UpdatedAt, v.CreatedAt), gateNow) {
				continue
			}
			matched, err := meetsSeverityThreshold(v.Severity, failOn)
			if err != nil {
				return err
			}
			if matched {
				thresholdMet = true
				break
			}
		}
		if thresholdMet {
			return &qualityGateFailedError{threshold: failOn}
		}
	}

	// Three-way CI outcome: a run that found nothing but did not fully complete
	// is "incomplete", not "clean". Gated findings (exit 2) take precedence.
	if requireComplete && assessment.Incomplete() {
		return &incompleteAssessmentError{summary: assessment.Summary()}
	}

	return nil
}

// runExportSIEM exports stored findings in a SIEM format (cef or stix).
func runExportSIEM(cfg *config.Config, projectID, outFile, format string) error {
	format = strings.ToLower(strings.TrimSpace(format))
	if format != "cef" && format != "stix" {
		return fmt.Errorf("unsupported SIEM format %q (supported: cef, stix)", format)
	}

	dbPath := strings.TrimSpace(cfg.Database.Path)
	if dbPath == "" {
		dbPath = "data/conversations.db"
	}
	if dir := filepath.Dir(dbPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("failed to create database directory: %w", err)
		}
	}

	db, err := database.NewDB(dbPath, zap.NewNop())
	if err != nil {
		return fmt.Errorf("failed to open database: %w", err)
	}
	defer db.Close()

	filter := database.VulnerabilityListFilter{ProjectID: strings.TrimSpace(projectID)}
	access := database.RBACListAccess{Scope: database.RBACScopeAll}

	set, err := findings.Load(db, filter, access)
	if err != nil {
		return fmt.Errorf("failed to load findings: %w", err)
	}
	vulns := set.Items
	reportFindingValidation(os.Stderr, set)

	var out []byte
	switch format {
	case "cef":
		out, err = siemexport.RenderCEF(vulns)
	case "stix":
		out, err = siemexport.RenderSTIX(vulns, time.Now().UTC())
	}
	if err != nil {
		return err
	}

	if outFile != "" {
		if err := atomicfile.WriteFile(outFile, out, 0o644); err != nil {
			return fmt.Errorf("failed to write %s output to %s: %w", strings.ToUpper(format), outFile, err)
		}
		fmt.Fprintf(os.Stderr, "Exported %d findings to %s: %s\n", len(vulns), strings.ToUpper(format), outFile)
	} else {
		fmt.Print(string(out))
	}
	return nil
}

// loadFPShareKey reads the key used to hash titles and targets in the
// anonymized FP-sharing export. A file is preferred over an environment
// variable, and both are preferred over an argument, so the key does not land
// in shell history or the process table. Surrounding whitespace (such as a
// trailing newline) is trimmed.
func loadFPShareKey(keyFile string) ([]byte, error) {
	if keyFile = strings.TrimSpace(keyFile); keyFile != "" {
		raw, err := os.ReadFile(keyFile)
		if err != nil {
			return nil, fmt.Errorf("read FP-sharing key file: %w", err)
		}
		key := []byte(strings.TrimSpace(string(raw)))
		if len(key) < fpshare.MinKeyLength {
			return nil, fmt.Errorf("FP-sharing key in %s is %d bytes; at least %d are required", keyFile, len(key), fpshare.MinKeyLength)
		}
		return key, nil
	}
	if env := strings.TrimSpace(os.Getenv("KESTREL_FP_SHARE_KEY")); env != "" {
		if len(env) < fpshare.MinKeyLength {
			return nil, fmt.Errorf("$KESTREL_FP_SHARE_KEY is %d bytes; at least %d are required", len(env), fpshare.MinKeyLength)
		}
		return []byte(env), nil
	}
	return nil, fmt.Errorf("anonymized FP sharing needs a key: set -fp-share-key-file <path> or $KESTREL_FP_SHARE_KEY (at least %d bytes)", fpshare.MinKeyLength)
}

// runExportFPShare writes an anonymized corpus of the project's suppressed false
// positives. It reads through the fail-closed findings gate and a project's
// suppressions, so an unreadable store is an error rather than a smaller (and
// misleadingly cleaner) corpus.
func runExportFPShare(cfg *config.Config, projectID, outFile string, key []byte) error {
	dbPath := strings.TrimSpace(cfg.Database.Path)
	if dbPath == "" {
		dbPath = "data/conversations.db"
	}
	if dir := filepath.Dir(dbPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("failed to create database directory: %w", err)
		}
	}

	db, err := database.NewDB(dbPath, zap.NewNop())
	if err != nil {
		return fmt.Errorf("failed to open database: %w", err)
	}
	defer db.Close()

	projectID = strings.TrimSpace(projectID)
	set, err := findings.Load(db, database.VulnerabilityListFilter{ProjectID: projectID}, database.RBACListAccess{Scope: database.RBACScopeAll})
	if err != nil {
		return fmt.Errorf("failed to load findings: %w", err)
	}
	reportFindingValidation(os.Stderr, set)

	suppressions, err := db.SuppressionMap(projectID)
	if err != nil {
		return fmt.Errorf("failed to load suppressions: %w", err)
	}

	corpus, err := fpshare.Build(set.Items, suppressions, key)
	if err != nil {
		return err
	}
	out, err := fpshare.Marshal(corpus, true)
	if err != nil {
		return err
	}
	out = append(out, '\n')

	if outFile != "" {
		if err := atomicfile.WriteFile(outFile, out, 0o644); err != nil {
			return fmt.Errorf("failed to write FP-sharing corpus to %s: %w", outFile, err)
		}
		fmt.Fprintf(os.Stderr, "Exported %d anonymized false-positive pattern(s) to %s\n", len(corpus.Records), outFile)
	} else {
		fmt.Print(string(out))
	}
	return nil
}

// runExportBundle publishes a content-addressed evidence bundle (Markdown
// report, SARIF, CEF, coverage and assessment JSON) into a directory, together
// with a manifest that makes the publication idempotent and tamper-evident.
func runExportBundle(cfg *config.Config, projectID, outDir string, scrub, force, redactPoC bool, ancestorCheckpoint string, authEvidence *report.AuthorizationEvidence) error {
	dbPath := strings.TrimSpace(cfg.Database.Path)
	if dbPath == "" {
		dbPath = "data/conversations.db"
	}
	if dir := filepath.Dir(dbPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("failed to create database directory: %w", err)
		}
	}

	db, err := database.NewDB(dbPath, zap.NewNop())
	if err != nil {
		return fmt.Errorf("failed to open database: %w", err)
	}
	defer db.Close()

	var proj *database.Project
	if strings.TrimSpace(projectID) != "" {
		proj, err = db.GetProject(strings.TrimSpace(projectID))
		if err != nil {
			return fmt.Errorf("project %q not found: %w", projectID, err)
		}
	}

	// Assemble the deliverable from committed state through one fail-closed
	// seam. A store that cannot be fully read is a class failure here: a bundle
	// assembled from a partial set would look exactly like a complete one.
	ev, err := evidence.Load(db, strings.TrimSpace(projectID))
	if err != nil {
		return fmt.Errorf("failed to load committed evidence: %w", err)
	}
	reportFindingValidation(os.Stderr, ev.Findings)
	vulns := ev.Findings.Items
	execs := ev.Executions
	decisions := ev.Decisions
	verdicts := ev.Verdicts
	suppressions := ev.Suppressions
	testObjects := ev.TestObjects
	testCoverage := ev.TestCoverage

	assessment := report.BuildAssessment(execs)
	coverage := report.BuildCoverage(execs)

	// One canonical document, many formats: the Markdown, the SARIF and the
	// versioned report JSON in this bundle are all rendered from the same
	// document, so the facts they carry — severity buckets, levels, fingerprints,
	// suppressions, verdicts, coverage and completeness — cannot drift between
	// them. The reference instant comes from committed state when there is any,
	// so re-driving an unchanged store stays byte-identical across clock ticks
	// (and therefore adopts instead of conflict-failing on a later second).
	now := bundleReferenceTime(ev, proj)
	doc := report.BuildDocument(report.BuildInput{
		Project:             proj,
		Vulns:               vulns,
		ToolExecutions:      execs,
		Decisions:           decisions,
		TestObjects:         testObjects,
		Authorization:       authEvidence,
		Assessment:          assessment,
		Coverage:            coverage,
		Verdicts:            verdicts,
		Suppressions:        suppressions,
		Evidence:            ev.Artifacts,
		TestCoverageEntries: testCoverage,
		RedactPoC:           redactPoC,
		Reliability:         modeltier.FromConfig(cfg.FindingReliability),
		Relevance:           decay.FromConfig(cfg.FindingRelevance),
		Scoring:             triage.FromConfig(cfg.FindingScoring),
		GeneratedAt:         now,
		StartTime:           now,
		CommandLine:         "kestrel export bundle",
	})

	markdown := report.RenderMarkdownDocument(doc)

	sarifBytes, err := report.ToJSONDocument(doc, false, true)
	if err != nil {
		return fmt.Errorf("failed to generate SARIF: %w", err)
	}

	reportJSON, err := report.MarshalDocument(doc, report.MarshalOptions{Pretty: true})
	if err != nil {
		return fmt.Errorf("failed to encode canonical report: %w", err)
	}

	cef, err := siemexport.RenderCEF(vulns)
	if err != nil {
		return fmt.Errorf("failed to render CEF: %w", err)
	}

	coverageJSON, _ := json.MarshalIndent(coverage.Map(), "", "  ")
	assessmentJSON, _ := json.MarshalIndent(assessment.Map(), "", "  ")

	// The evidence summary names the exact committed state the bundle was built
	// from (counts plus a content address over the finding set and verdicts), so
	// a reader can correlate the deliverable with the store rather than take its
	// completeness on trust.
	evidenceHeading := ""
	if proj != nil {
		evidenceHeading = proj.Name
	}
	evidenceJSON, err := json.MarshalIndent(ev.Summary(evidenceHeading), "", "  ")
	if err != nil {
		return fmt.Errorf("failed to encode evidence summary: %w", err)
	}

	artifacts := map[string][]byte{
		"report.md":       []byte(markdown),
		"report.json":     append(reportJSON, '\n'),
		"findings.sarif":  sarifBytes,
		"findings.cef":    cef,
		"coverage.json":   append(coverageJSON, '\n'),
		"assessment.json": append(assessmentJSON, '\n'),
		"evidence.json":   append(evidenceJSON, '\n'),
	}

	if scrub {
		needles := producerIdentityNeedles()
		for name, data := range artifacts {
			scrubbed, serr := publication.ScrubProducerIdentity(data, needles)
			if serr != nil {
				return fmt.Errorf("failed to scrub %s: %w", name, serr)
			}
			artifacts[name] = scrubbed
		}
	}

	root := ""
	if proj != nil {
		root = proj.Name
	}
	manifest, adopted, err := publication.Publish(outDir, artifacts, publication.Options{Force: force, Root: root})
	if err != nil {
		return err
	}

	// Self-verify the committed publication before announcing success. A bundle
	// that does not round-trip against its own manifest is corrupt committed
	// evidence, which is a class failure — never a warning — because a corrupt
	// deliverable is worse than a missing one.
	if _, err := publication.Verify(outDir); err != nil {
		return fmt.Errorf("published evidence bundle failed verification: %w", err)
	}

	// Record the report's place in its lineage. The checkpoint pins this
	// publication by its manifest digest and links to the previous checkpoint in
	// the directory (or an explicit external ancestor), so a re-cut or retested
	// report proves which report it descends from rather than standing alone.
	cp, err := writeBundleCheckpoint(outDir, manifest, ancestorCheckpoint)
	if err != nil {
		return fmt.Errorf("failed to record report checkpoint: %w", err)
	}

	verb := "Published"
	if adopted {
		verb = "Adopted (byte-identical)"
	}
	fmt.Fprintf(os.Stdout, "%s evidence bundle: %s (%d artifacts)\n", verb, outDir, len(manifest.Entries))
	fmt.Fprintf(os.Stdout, "  digest: %s\n", manifest.Digest)
	fmt.Fprintf(os.Stdout, "  checkpoint: sequence %d, %s\n", cp.Sequence, cp.Digest)
	return nil
}

// bundleReferenceTime is the deterministic reference instant for a bundle: the
// newest committed record timestamp (including the project, when scoped), with
// the wall clock only as a fallback for a store that has no committed records.
func bundleReferenceTime(ev evidence.Set, proj *database.Project) time.Time {
	latest := ev.LatestTimestamp()
	if proj != nil {
		for _, t := range []time.Time{proj.CreatedAt, proj.UpdatedAt} {
			if t.IsZero() {
				continue
			}
			t = t.UTC()
			if latest.IsZero() || t.After(latest) {
				latest = t
			}
		}
	}
	if latest.IsZero() {
		return time.Now().UTC()
	}
	return latest.UTC().Truncate(time.Second)
}

// writeBundleCheckpoint records (or leaves in place) the report checkpoint for a
// published bundle. It is idempotent: a checkpoint already pinning this
// publication is left untouched, so re-driving an unchanged bundle does not
// rewrite it. When the pinned publication differs (a forced re-cut), the new
// checkpoint chains to the one already present; an explicit ancestor path
// overrides that with an external predecessor.
func writeBundleCheckpoint(dir string, manifest *publication.Manifest, ancestorPath string) (reportcheckpoint.Checkpoint, error) {
	path := reportcheckpoint.Path(dir)
	existing, err := reportcheckpoint.LoadIfPresent(path)
	if err != nil {
		return reportcheckpoint.Checkpoint{}, err
	}
	if existing != nil && existing.ManifestDigest == manifest.Digest {
		return *existing, nil
	}
	prev := existing
	if strings.TrimSpace(ancestorPath) != "" {
		ext, err := reportcheckpoint.Load(ancestorPath)
		if err != nil {
			return reportcheckpoint.Checkpoint{}, fmt.Errorf("failed to load ancestor checkpoint: %w", err)
		}
		prev = &ext
	}
	cp, err := reportcheckpoint.Next(prev, manifest.Version, manifest.Digest)
	if err != nil {
		return reportcheckpoint.Checkpoint{}, err
	}
	if err := reportcheckpoint.Write(path, cp); err != nil {
		return reportcheckpoint.Checkpoint{}, err
	}
	return cp, nil
}

// runVerifyBundle re-hashes an existing bundle against its manifest and, when a
// report checkpoint is present, confirms it pins this publication and — if an
// external ancestor is supplied — that the two form an unbroken chain.
func runVerifyBundle(dir, ancestorPath string) error {
	manifest, err := publication.Verify(dir)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stdout, "Bundle verified: %s (%d artifacts)\n", dir, len(manifest.Entries))
	fmt.Fprintf(os.Stdout, "  digest: %s\n", manifest.Digest)

	cp, err := reportcheckpoint.LoadIfPresent(reportcheckpoint.Path(dir))
	if err != nil {
		return err
	}
	if cp == nil {
		return nil
	}
	if cp.ManifestDigest != manifest.Digest {
		return fmt.Errorf("report checkpoint pins manifest %s but the bundle is %s", cp.ManifestDigest, manifest.Digest)
	}
	if strings.TrimSpace(ancestorPath) != "" {
		anc, err := reportcheckpoint.Load(ancestorPath)
		if err != nil {
			return fmt.Errorf("failed to load ancestor checkpoint: %w", err)
		}
		if err := reportcheckpoint.VerifyChain([]reportcheckpoint.Checkpoint{anc, *cp}); err != nil {
			return fmt.Errorf("report lineage is broken: %w", err)
		}
		fmt.Fprintf(os.Stdout, "  lineage: checkpoint %d descends from %s\n", cp.Sequence, anc.Digest)
	}
	fmt.Fprintf(os.Stdout, "  checkpoint: sequence %d, %s\n", cp.Sequence, cp.Digest)
	return nil
}

// producerIdentityNeedles returns host-local strings that should not travel in a
// shared bundle: the producer's home directory, hostname and working directory.
func producerIdentityNeedles() []string {
	var needles []string
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		needles = append(needles, home)
	}
	if host, err := os.Hostname(); err == nil && strings.TrimSpace(host) != "" {
		needles = append(needles, host)
	}
	if wd, err := os.Getwd(); err == nil && strings.TrimSpace(wd) != "" {
		needles = append(needles, wd)
	}
	return needles
}

// runPreflight executes the validate-only preflight and returns an error when a
// blocking check failed. It never contacts a model and never issues a probe
// beyond a TCP reachability check.
// splitCSVTrim splits a comma-separated flag value, trimming whitespace and
// dropping empty entries.
func splitCSVTrim(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if s := strings.TrimSpace(part); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func runPreflight(ctx context.Context, cfg *config.Config, targetsCSV, specFilesCSV, scopeFile, receiptsPath string, allowLinkLocal, requireAuthorization bool, timeout time.Duration, jsonOut bool) error {
	var targets []string
	for _, t := range strings.Split(targetsCSV, ",") {
		if s := strings.TrimSpace(t); s != "" {
			targets = append(targets, s)
		}
	}

	specFiles := splitCSVTrim(specFilesCSV)

	var scope *toolguard.ScopeFilePolicy
	if strings.TrimSpace(scopeFile) != "" {
		s, err := toolguard.LoadScopeFile(scopeFile)
		if err != nil {
			return fmt.Errorf("failed to load scope file: %w", err)
		}
		scope = s
	}

	authOpts := &preflight.AuthorizationOptions{Required: requireAuthorization}
	if strings.TrimSpace(receiptsPath) != "" {
		log, err := authorization.Load(receiptsPath)
		if err != nil {
			return fmt.Errorf("failed to load authorization log: %w", err)
		}
		authOpts.Log = log
		if d, derr := digestIfSet(scopeFile); derr == nil {
			authOpts.ScopeDigest = d
		} else {
			return fmt.Errorf("failed to digest scope file: %w", derr)
		}
	} else if scopeFile != "" {
		// The authorization check must see the same scope bytes as the target
		// check, even when no receipt log was supplied (it then warns).
		if d, derr := digestIfSet(scopeFile); derr == nil {
			authOpts.ScopeDigest = d
		}
	}

	rep := preflight.Run(ctx, preflight.Options{
		Config:            cfg,
		Targets:           targets,
		SpecFiles:         specFiles,
		Scope:             scope,
		HardenedScopeFile: scopeFile,
		AllowLinkLocal:    allowLinkLocal,
		Timeout:           timeout,
		Authorization:     authOpts,
	})

	if jsonOut {
		preflight.PrintJSON(os.Stdout, rep)
	} else {
		preflight.PrintReport(os.Stdout, rep)
	}

	if !rep.OK {
		return fmt.Errorf("preflight found blocking issues (%s)", rep.Summary())
	}
	return nil
}

// verifyExitError signals a completed-but-not-proven verification (exit 1).
type verifyExitError struct{ exitCode int }

func (e *verifyExitError) Error() string {
	return fmt.Sprintf("finding not proven by verification oracle (exit %d)", e.exitCode)
}

// runVerifyVuln runs the non-LLM verification oracle against a stored finding
// and persists the verdict. Exit 0 means verified; exit 1 means the oracle
// reached no positive verdict (inconclusive or refuted, both honest non-proofs).
func runVerifyVuln(cfg *config.Config, vulnID, targetOverride, recipeFile, oobStateFile string) error {
	vulnID = strings.TrimSpace(vulnID)
	if vulnID == "" {
		return errors.New("a vulnerability id is required (e.g. kestrel verify <vuln-id>)")
	}

	dbPath := strings.TrimSpace(cfg.Database.Path)
	if dbPath == "" {
		dbPath = "data/conversations.db"
	}
	db, err := database.NewDB(dbPath, zap.NewNop())
	if err != nil {
		return fmt.Errorf("failed to open database: %w", err)
	}
	defer db.Close()

	vuln, err := db.GetVulnerability(vulnID)
	if err != nil {
		return fmt.Errorf("failed to load vulnerability: %w", err)
	}
	if vuln == nil {
		return fmt.Errorf("vulnerability %s not found", vulnID)
	}

	fallbackURL := strings.TrimSpace(targetOverride)
	if fallbackURL == "" {
		fallbackURL = strings.TrimSpace(vuln.Target)
	}

	var oobSess *oob.Session
	if p := strings.TrimSpace(oobStateFile); p != "" {
		sess, oobErr := oob.Load(p)
		if oobErr != nil {
			return fmt.Errorf("load OOB session %s: %w", p, oobErr)
		}
		oobSess = sess
	}
	oobDomain := ""
	if oobSess != nil {
		oobDomain = oobSess.PayloadDomain
	}

	recipe := verify.RecipeForFinding(verify.Finding{
		ID:          vuln.ID,
		Target:      vuln.Target,
		Title:       vuln.Title,
		Description: vuln.Description,
		ReproSteps:  vuln.ReproSteps,
		Evidence:    vuln.Evidence,
		Type:        vuln.Type,
		CWE:         vuln.CWE,
		CVE:         vuln.CVE,
	}, oobDomain)
	if strings.TrimSpace(recipeFile) != "" {
		data, readErr := os.ReadFile(recipeFile)
		if readErr != nil {
			return fmt.Errorf("failed to read verification recipe: %w", readErr)
		}
		var r verify.Recipe
		if unmarshalErr := json.Unmarshal(data, &r); unmarshalErr != nil {
			return fmt.Errorf("invalid verification recipe JSON: %w", unmarshalErr)
		}
		if strings.TrimSpace(r.URL) == "" {
			r.URL = fallbackURL
		}
		recipe = r
	}
	if recipe.IsZero() {
		return fmt.Errorf("no usable verification target: %s is not an http(s) URL and no recipe/target was supplied", vuln.Target)
	}

	recipeJSON, _ := json.Marshal(recipe)
	candidate := recipe.Candidate(vuln.ID, fallbackURL)

	prober := verify.NewHTTPProber(20 * time.Second)
	checks := []verify.Check{
		&verify.DifferentialCheck{Prober: prober},
		&verify.TimingCheck{Prober: prober},
	}
	// An out-of-band callback is the strongest rung: it proves the target
	// reached a host that only this run controls. It runs only when a saved
	// session is supplied, since it needs a live interaction server.
	if oobSess != nil {
		checks = append(checks, &verify.OOBCheck{
			Prober:  prober,
			Sink:    &oob.Sink{Client: &oob.Client{Server: oobSess.Server}, Session: oobSess},
			Timeout: 30 * time.Second,
		})
	}
	oracle := &verify.Oracle{Checks: checks}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	res := oracle.Verify(ctx, candidate)

	if _, saveErr := db.SaveVerification(&database.FindingVerification{
		VulnerabilityID: vuln.ID,
		ProjectID:       vuln.ProjectID,
		Verdict:         string(res.Verdict),
		Method:          res.Method,
		Evidence:        res.Evidence,
		RecipeJSON:      string(recipeJSON),
		ObservedAt:      res.ObservedAt,
	}); saveErr != nil {
		return fmt.Errorf("failed to persist verification: %w", saveErr)
	}

	out, _ := json.MarshalIndent(res, "", "  ")
	fmt.Println(string(out))

	if res.Verified() {
		return nil
	}
	return &verifyExitError{exitCode: 1}
}

// reportFindingValidation prints a bounded, actionable warning when findings
// failed validation, so an invalid finding is surfaced rather than silently
// excluded from a count or a gate.
func reportFindingValidation(w io.Writer, set findings.Set) {
	if set.InvalidCount() == 0 {
		return
	}
	fmt.Fprintf(w, "[FINDINGS] %d finding(s) failed validation: %s — they are still reported, but are excluded from severity counts and cannot be gated.\n",
		set.InvalidCount(), set.Summary())
}

func meetsSeverityThreshold(severity, threshold string) (bool, error) {
	weights := map[string]int{
		"critical": 5,
		"high":     4,
		"medium":   3,
		"low":      2,
		"info":     1,
	}
	tKey := strings.ToLower(strings.TrimSpace(threshold))
	t, ok := weights[tKey]
	if !ok {
		return false, fmt.Errorf("invalid -sarif-fail-on threshold %q (must be one of: critical, high, medium, low, info)", threshold)
	}
	sKey := strings.ToLower(strings.TrimSpace(severity))
	v := weights[sKey]
	return v >= t, nil
}

func runRetestVuln(cfg *config.Config, vulnID, targetOverride string) error {
	vulnID = strings.TrimSpace(vulnID)
	if vulnID == "" {
		return errors.New("target vulnerability ID is required (e.g. kestrel replay <vuln-id>)")
	}
	dbPath := strings.TrimSpace(cfg.Database.Path)
	if dbPath == "" {
		dbPath = "data/conversations.db"
	}
	if _, err := os.Stat(dbPath); err != nil {
		return fmt.Errorf("database does not exist: %s", dbPath)
	}

	db, err := database.NewDB(dbPath, zap.NewNop())
	if err != nil {
		return fmt.Errorf("failed to open database: %w", err)
	}
	defer db.Close()

	vuln, err := db.GetVulnerability(vulnID)
	if err != nil {
		return fmt.Errorf("failed to retrieve vulnerability %s: %w", vulnID, err)
	}
	if vuln == nil {
		return fmt.Errorf("vulnerability %s not found", vulnID)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	result, err := report.RunVulnerabilityRetest(ctx, vuln, targetOverride)
	if err != nil {
		return fmt.Errorf("retest failed to execute: %w", err)
	}

	// Record the outcome without overwriting the finding's original evidence,
	// description, reproduction steps or earlier retest notes. Status moves
	// use the same validated lifecycle transitions as the API.
	statusBefore := database.NormalizeFindingStatus(vuln.Status)
	statusAfter := statusBefore
	statusChanged := false
	statusNote := ""
	desired := ""
	switch result.Outcome {
	case report.RetestOutcomeFixed:
		desired = "fixed"
	case report.RetestOutcomeStillReproducible:
		desired = "confirmed"
	}
	if desired != "" && desired != statusBefore {
		if transErr := db.TransitionVulnerabilityStatus(vuln.ID, desired, "cli", "Automated CI retest outcome: "+result.Outcome); transErr != nil {
			statusNote = transErr.Error()
		} else {
			statusChanged = true
			statusAfter = desired
		}
	}
	result.StatusBefore = statusBefore
	result.StatusAfter = statusAfter
	result.StatusChanged = statusChanged
	result.StatusNote = statusNote
	if targetOverride != "" {
		result.Target = targetOverride
	}

	noteOutcome := strings.ToUpper(strings.ReplaceAll(result.Outcome, "_", " "))
	note := fmt.Sprintf("Automated CI retest on %s: %s.", result.Timestamp, noteOutcome)
	if result.Message != "" {
		note += " " + result.Message
	}
	if statusChanged {
		note += fmt.Sprintf(" Status moved %s -> %s.", statusBefore, statusAfter)
	} else if statusNote != "" {
		note += " Status unchanged: " + statusNote
	}
	if err := db.AppendVulnerabilityRetestNote(vuln.ID, note); err != nil {
		return fmt.Errorf("failed to append retest note: %w", err)
	}
	target := strings.TrimSpace(targetOverride)
	if target == "" {
		target = strings.TrimSpace(vuln.Target)
	}
	saved, err := db.SaveFindingRetest(&database.FindingRetest{
		VulnerabilityID: vuln.ID,
		Outcome:         result.Outcome,
		ExitCode:        result.ExitCode,
		Target:          target,
		Message:         result.Message,
		Output:          result.Output,
		StatusBefore:    statusBefore,
		StatusAfter:     statusAfter,
		StatusChanged:   statusChanged,
		EvidenceSHA256:  fmt.Sprintf("%x", sha256.Sum256([]byte(vuln.Evidence))),
		ActorUserID:     "cli",
	})
	if err != nil {
		return fmt.Errorf("failed to persist retest history: %w", err)
	}
	if saved != nil {
		result.RetestID = saved.ID
	}

	switch result.Outcome {
	case report.RetestOutcomeFixed:
		fmt.Fprintf(os.Stdout, "SUCCESS: Vulnerability %s verified as RESOLVED (status=%s, exit_code=%d)\n", vuln.ID, statusAfter, result.ExitCode)
		if result.Output != "" {
			fmt.Println(result.Output)
		}
		return nil
	case report.RetestOutcomeStillReproducible:
		fmt.Fprintf(os.Stderr, "FAILURE: Vulnerability %s is STILL ACTIVE (status=%s, exit_code=%d)\n", vuln.ID, statusAfter, result.ExitCode)
		if result.Output != "" {
			fmt.Fprintln(os.Stderr, result.Output)
		}
		return &retestExitError{exitCode: 1}
	default:
		fmt.Fprintf(os.Stderr, "ERROR: Vulnerability %s retest inconclusive (exit_code=%d): %s\n", vuln.ID, result.ExitCode, result.Message)
		if result.Output != "" {
			fmt.Fprintln(os.Stderr, result.Output)
		}
		return &retestExitError{exitCode: 2}
	}
}

func runReportShare(cfg *config.Config, projectID string, ttl time.Duration, passphrase, baseURL string) error {
	dbPath := strings.TrimSpace(cfg.Database.Path)
	if dbPath == "" {
		dbPath = "data/conversations.db"
	}
	if _, err := os.Stat(dbPath); err != nil {
		return fmt.Errorf("database does not exist: %s", dbPath)
	}

	db, err := database.NewDB(dbPath, zap.NewNop())
	if err != nil {
		return fmt.Errorf("failed to open database: %w", err)
	}
	defer db.Close()

	proj, err := db.GetProject(projectID)
	if err != nil {
		return fmt.Errorf("failed to retrieve project: %w", err)
	}
	if proj == nil {
		return fmt.Errorf("project %q not found", projectID)
	}

	jwtSecret := []byte(cfg.Auth.JWTSecret)
	if len(jwtSecret) == 0 {
		jwtSecret = []byte("kestrel-share-signing-key-default")
	}

	expiresAt := time.Now().Add(ttl)
	token, tokenHash, err := report.CreateShareToken(projectID, expiresAt, jwtSecret)
	if err != nil {
		return fmt.Errorf("failed to generate share token: %w", err)
	}

	var passphraseHash string
	if strings.TrimSpace(passphrase) != "" {
		hsh, err := security.HashPassword(strings.TrimSpace(passphrase))
		if err != nil {
			return fmt.Errorf("failed to hash passphrase: %w", err)
		}
		passphraseHash = hsh
	}

	share := &database.ReportShare{
		ProjectID:      projectID,
		TokenHash:      tokenHash,
		PassphraseHash: passphraseHash,
		ExpiresAt:      expiresAt,
		CreatedAt:      time.Now(),
	}
	if err := db.CreateReportShare(share); err != nil {
		return fmt.Errorf("failed to store share link: %w", err)
	}

	if baseURL == "" {
		scheme := "http"
		if config.MainWebUIUsesHTTPS(&cfg.Server) {
			scheme = "https"
		}
		host := cfg.Server.Host
		if host == "" || host == "0.0.0.0" {
			host = "localhost"
		}
		port := cfg.Server.Port
		if port <= 0 {
			port = 8080
		}
		baseURL = fmt.Sprintf("%s://%s:%d", scheme, host, port)
	}
	baseURL = strings.TrimRight(baseURL, "/")

	shareURL := fmt.Sprintf("%s/r/%s", baseURL, token)
	badgeURL := fmt.Sprintf("%s/badge/%s?token=%s", baseURL, projectID, token)

	fmt.Printf("\n=== Kestrel Report Share Permalink ===\n")
	fmt.Printf("Project:      %s (%s)\n", proj.Name, proj.ID)
	fmt.Printf("Share Link:   %s\n", shareURL)
	fmt.Printf("Status Badge: %s\n", badgeURL)
	if passphrase != "" {
		fmt.Printf("Passphrase:   %s\n", passphrase)
	}
	fmt.Printf("Expires At:   %s\n", expiresAt.Format(time.RFC3339))
	fmt.Printf("\nMarkdown Badge:\n[![Kestrel Security Status](%s)](%s)\n\n", badgeURL, shareURL)
	return nil
}

// splitHostList parses a comma-separated host allowlist. Empty entries are
// dropped so a trailing comma cannot quietly widen the list.
func splitHostList(raw string) []string {
	out := []string{}
	for _, part := range strings.Split(raw, ",") {
		if h := strings.TrimSpace(part); h != "" {
			out = append(out, h)
		}
	}
	return out
}

// webSearchEndpointHost resolves the host the web_search tool will call, using
// the same provider defaults as internal/websearch, so the egress guard can
// exempt exactly that host.
func webSearchEndpointHost(cfg *config.Config) string {
	if cfg == nil {
		return ""
	}
	base := strings.TrimSpace(cfg.WebSearch.BaseURL)
	if base == "" {
		if strings.EqualFold(strings.TrimSpace(cfg.WebSearch.Provider), "tavily") {
			base = "https://api.tavily.com"
		} else {
			base = "https://api.search.brave.com"
		}
	}
	u, err := url.Parse(base)
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Host
}
