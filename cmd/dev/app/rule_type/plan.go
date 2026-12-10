// SPDX-FileCopyrightText: Copyright 2026 The Minder Authors
// SPDX-License-Identifier: Apache-2.0

package rule_type

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"google.golang.org/protobuf/proto"

	"github.com/mindersec/minder/internal/engine/actions/remediate"
	"github.com/mindersec/minder/internal/engine/actions/remediate/plan"
	engif "github.com/mindersec/minder/internal/engine/interfaces"
	minderv1 "github.com/mindersec/minder/pkg/api/protobuf/go/minder/v1"
	evalif "github.com/mindersec/minder/pkg/engine/v1/interfaces"
	"github.com/mindersec/minder/pkg/profiles/models"
	provifv1 "github.com/mindersec/minder/pkg/providers/v1"
)

// writeRemediationPlan renders the rule's remediation for a failed evaluation
// and writes it to path. It never changes anything on the provider.
func writeRemediationPlan(
	ctx context.Context,
	cmd *cobra.Command,
	rt *minderv1.RuleType,
	prov provifv1.Provider,
	ent proto.Message,
	entityName string,
	evalStatus *engif.EvalStatusParams,
	path string,
) error {
	if !errors.Is(evalStatus.GetEvalErr(), evalif.ErrEvaluationFailed) {
		cmd.Printf("Not writing a plan: the rule did not fail, so there is nothing to remediate\n")
		return nil
	}

	action, err := remediate.NewRuleRemediator(rt, prov, models.ActionOptDryRun)
	if err != nil {
		return fmt.Errorf("cannot create remediator: %w", err)
	}
	planner, ok := action.(plan.Planner)
	if !ok {
		return fmt.Errorf("remediation type %q cannot produce a plan yet", action.Type())
	}

	p, err := planner.Plan(ctx, ent, evalStatus)
	if err != nil {
		return fmt.Errorf("cannot plan remediation: %w", err)
	}
	p.RuleType = rt.GetName()
	p.Rule = evalStatus.GetRule().Name
	p.Entity = entityName

	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return fmt.Errorf("cannot encode plan: %w", err)
	}
	if err := os.WriteFile(filepath.Clean(path), append(b, '\n'), 0o600); err != nil {
		return fmt.Errorf("cannot write plan: %w", err)
	}
	if err := p.WriteText(cmd.OutOrStdout()); err != nil {
		return err
	}
	cmd.Printf("\nPlan written to %s\n", path)
	return nil
}

// CmdApply is the command for applying a remediation plan
func CmdApply() *cobra.Command {
	applyCmd := &cobra.Command{
		Use:   "apply",
		Short: "Apply a remediation plan written by 'mindev ruletype test --plan-out'",
		Long: `Apply a remediation plan with your own token.

The plan is shown first and nothing is changed until you confirm. For pull
request plans, apply refuses to run if the base branch moved since the plan
was made.`,
		RunE:         applyCmdRun,
		SilenceUsage: true,
	}
	applyCmd.Flags().StringP("plan", "f", "", "plan file to apply")
	applyCmd.Flags().StringP("token", "t", "", "token to authenticate to the provider. "+
		"Can also be set via the TEST_AUTH_TOKEN environment variable.")
	applyCmd.Flags().BoolP("yes", "y", false, "apply without asking for confirmation")
	if err := applyCmd.MarkFlagRequired("plan"); err != nil {
		applyCmd.Printf("Error marking flag as required: %s", err)
	}
	return applyCmd
}

func applyCmdRun(cmd *cobra.Command, _ []string) error {
	path, err := cmd.Flags().GetString("plan")
	if err != nil {
		return err
	}
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return fmt.Errorf("cannot read plan: %w", err)
	}
	p := &plan.Plan{}
	if err := json.Unmarshal(b, p); err != nil {
		return fmt.Errorf("cannot decode plan: %w", err)
	}
	if err := p.WriteText(cmd.OutOrStdout()); err != nil {
		return err
	}
	if len(p.Steps) == 0 {
		return nil
	}

	if yes, _ := cmd.Flags().GetBool("yes"); !yes {
		cmd.Printf("\nApply this plan? [y/N] ")
		answer, _ := bufio.NewReader(cmd.InOrStdin()).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(answer)); a != "y" && a != "yes" {
			cmd.Printf("Not applied\n")
			return nil
		}
	}

	ctx := cmd.Context()
	token, _ := cmd.Flags().GetString("token")
	if token == "" {
		token = viper.GetString("test.auth.token")
	}
	prov, err := getProvider(ctx, "github", token, "")
	if err != nil {
		return err
	}
	cli, err := provifv1.As[provifv1.REST](prov)
	if err != nil {
		return fmt.Errorf("provider does not implement the REST trait: %w", err)
	}
	done, err := plan.Execute(ctx, cli, p)
	for _, d := range done {
		cmd.Printf("Done: %s\n", d)
	}
	if err != nil {
		return err
	}
	cmd.Printf("Applied\n")
	return nil
}
