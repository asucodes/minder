// SPDX-FileCopyrightText: Copyright 2023 The Minder Authors
// SPDX-License-Identifier: Apache-2.0

// Package rest provides the REST remediation engine
package rest

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/mindersec/minder/internal/engine/actions/remediate/plan"
	"github.com/mindersec/minder/internal/engine/interfaces"
	"github.com/mindersec/minder/internal/util"
	pb "github.com/mindersec/minder/pkg/api/protobuf/go/minder/v1"
	engerrors "github.com/mindersec/minder/pkg/engine/errors"
	"github.com/mindersec/minder/pkg/profiles/models"
	provifv1 "github.com/mindersec/minder/pkg/providers/v1"
)

const (
	// RemediateType is the type of the REST remediation engine
	RemediateType = "rest"

	// methodBytesLimit is the maximum number of bytes for the HTTP method
	methodBytesLimit = 10

	// endpointBytesLimit is the maximum number of bytes for the endpoint
	endpointBytesLimit = 1024

	// bodyBytesLimit is the maximum number of bytes for the body
	bodyBytesLimit = 5120
)

// Remediator keeps the status for a rule type that uses REST remediation
type Remediator struct {
	actionType       interfaces.ActionType
	method           *util.SafeTemplate
	cli              provifv1.REST
	endpointTemplate *util.SafeTemplate
	bodyTemplate     *util.SafeTemplate
	// Setting defines the current action setting. e.g. dry-run, on, off
	setting models.ActionOpt
}

// NewRestRemediate creates a new REST rule data ingest engine
func NewRestRemediate(
	actionType interfaces.ActionType, restCfg *pb.RestType, cli provifv1.REST,
	setting models.ActionOpt,
) (*Remediator, error) {
	if actionType == "" {
		return nil, fmt.Errorf("action type cannot be empty")
	}

	endpointTmpl, err := util.NewSafeTextTemplate(&restCfg.Endpoint, "endpoint")
	if err != nil {
		return nil, fmt.Errorf("invalid endpoint: %w", err)
	}

	var bodyTmpl *util.SafeTemplate
	if restCfg.Body != nil {
		bodyTmpl, err = util.NewSafeTextTemplate(restCfg.Body, "body")
		if err != nil {
			return nil, fmt.Errorf("invalid body: %w", err)
		}
	}

	methodStr := cmp.Or(restCfg.Method, http.MethodPatch)
	methodTemplate, err := util.NewSafeTextTemplate(&methodStr, "method")
	if err != nil {
		return nil, fmt.Errorf("invalid method: %w", err)
	}

	return &Remediator{
		cli:              cli,
		actionType:       actionType,
		method:           methodTemplate,
		endpointTemplate: endpointTmpl,
		bodyTemplate:     bodyTmpl,
		setting:          setting,
	}, nil
}

// EndpointTemplateParams is the parameters for the REST endpoint template
type EndpointTemplateParams struct {
	// Entity is the entity to be evaluated
	Entity any
	// Profile is the parameters to be used in the template
	Profile map[string]any
	// Params are the rule instance parameters
	Params map[string]any
	// EvalResultOutput is the output from the rule evaluation
	EvalResultOutput any
}

// Class returns the action type of the remediation engine
func (r *Remediator) Class() interfaces.ActionType {
	return r.actionType
}

// Type returns the action subtype of the remediation engine
func (*Remediator) Type() string {
	return RemediateType
}

// GetOnOffState returns the alert action state read from the profile
func (r *Remediator) GetOnOffState() models.ActionOpt {
	return models.ActionOptOrDefault(r.setting, models.ActionOptOff)
}

// Do perform the remediation
func (r *Remediator) Do(
	ctx context.Context,
	cmd interfaces.ActionCmd,
	entity protoreflect.ProtoMessage,
	params interfaces.ActionsParams,
	_ *json.RawMessage,
) (json.RawMessage, error) {
	// Remediating through rest doesn't really have a turn-off behavior so
	// only proceed with the remediation if the command is to turn on the action
	if cmd != interfaces.ActionCmdOn {
		return nil, engerrors.ErrActionSkipped
	}

	step, err := r.render(ctx, entity, params)
	if err != nil {
		return nil, err
	}

	zerolog.Ctx(ctx).Debug().
		Msgf("remediating with endpoint: [%s] and body [%+v]", step.Endpoint, step.Body)

	switch r.setting {
	case models.ActionOptOn:
		err = plan.ExecuteHTTP(ctx, r.cli, step)
	case models.ActionOptDryRun:
		err = r.dryRun(ctx, step)
	case models.ActionOptOff, models.ActionOptUnknown:
		err = errors.New("unexpected action")
	}
	return nil, err
}

// Plan renders the remediation into a single REST call without sending it.
func (r *Remediator) Plan(
	ctx context.Context, entity proto.Message, params interfaces.ActionsParams,
) (*plan.Plan, error) {
	step, err := r.render(ctx, entity, params)
	if err != nil {
		return nil, err
	}
	return &plan.Plan{
		Version:     plan.Version,
		Remediation: RemediateType,
		Requires:    plan.GitHubPermissionsForHTTP(step.Method, step.Endpoint),
		Steps:       []plan.Step{{HTTP: step}},
	}, nil
}

// render fills in the method, endpoint and body templates. Do and Plan both
// use it, so a plan is exactly what a live remediation would send.
func (r *Remediator) render(
	ctx context.Context, entity protoreflect.ProtoMessage, params interfaces.ActionsParams,
) (*plan.HTTPStep, error) {
	retp := &EndpointTemplateParams{
		Entity:  entity,
		Profile: params.GetRule().Def,
		Params:  params.GetRule().Params,
	}
	if params.GetEvalResult() != nil {
		retp.EvalResultOutput = params.GetEvalResult().Output
	}

	method := new(bytes.Buffer)
	if err := r.method.Execute(ctx, method, retp, methodBytesLimit); err != nil {
		return nil, fmt.Errorf("cannot execute method template: %w", err)
	}

	endpoint := new(bytes.Buffer)
	if err := r.endpointTemplate.Execute(ctx, endpoint, retp, endpointBytesLimit); err != nil {
		return nil, fmt.Errorf("cannot execute endpoint template: %w", err)
	}

	body := new(bytes.Buffer)
	if r.bodyTemplate != nil {
		if err := r.bodyTemplate.Execute(ctx, body, retp, bodyBytesLimit); err != nil {
			return nil, fmt.Errorf("cannot execute endpoint template: %w", err)
		}
	}

	return &plan.HTTPStep{
		Method:   strings.ToUpper(method.String()),
		Endpoint: endpoint.String(),
		Body:     body.String(),
	}, nil
}

func (r *Remediator) dryRun(ctx context.Context, step *plan.HTTPStep) error {
	curlCmd, err := util.GenerateCurlCommand(ctx, step.Method, r.cli.GetBaseURL(), step.Endpoint, step.Body)
	if err != nil {
		return fmt.Errorf("cannot generate curl command: %w", err)
	}

	log.Printf("run the following curl command: \n%s\n", curlCmd)
	return nil
}
