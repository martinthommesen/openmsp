package blueprint

import (
	"fmt"
	"sync"

	"github.com/google/cel-go/cel"
)

const (
	MaxCELCostLimit = uint64(5000)
	MaxCELExprBytes = 2048
)

// Evaluator compiles, caches, and runs side-effect-free, cost-bounded CEL expressions
// for Blueprint `ui_visibility_expr`, `transition_guard_expr`, `team_routing_expr`,
// and `priority_calc_expr`.
type Evaluator struct {
	env        *cel.Env
	guardCache sync.Map // expr string -> cel.Program
	routeCache sync.Map // expr string -> cel.Program
	prioCache  sync.Map // expr string -> cel.Program
}

func NewEvaluator() (*Evaluator, error) {
	env, err := cel.NewEnv(
		cel.Variable("kind", cel.StringType),
		cel.Variable("severity", cel.StringType),
		cel.Variable("priority", cel.IntType),
		cel.Variable("from_state", cel.StringType),
		cel.Variable("to_state", cel.StringType),
		cel.Variable("environment", cel.StringType),
		cel.Variable("fields", cel.MapType(cel.StringType, cel.DynType)),
	)
	if err != nil {
		return nil, fmt.Errorf("init CEL environment: %w", err)
	}
	return &Evaluator{env: env}, nil
}

type EvalContext struct {
	Kind        string
	Severity    string
	Priority    int64
	FromState   string
	ToState     string
	Environment string
	Fields      map[string]any
}

func (c EvalContext) activation() map[string]any {
	fields := c.Fields
	if fields == nil {
		fields = map[string]any{}
	}
	return map[string]any{
		"kind":        c.Kind,
		"severity":    c.Severity,
		"priority":    c.Priority,
		"from_state":  c.FromState,
		"to_state":    c.ToState,
		"environment": c.Environment,
		"fields":      fields,
	}
}

func (e *Evaluator) compileGuardProgram(expr string) (cel.Program, error) {
	if len(expr) > MaxCELExprBytes {
		return nil, fmt.Errorf("CEL guard exceeds %d-byte cost guard", MaxCELExprBytes)
	}
	if cached, ok := e.guardCache.Load(expr); ok {
		return cached.(cel.Program), nil
	}
	ast, issues := e.env.Compile(expr)
	if issues != nil && issues.Err() != nil {
		return nil, fmt.Errorf("compile CEL guard: %w", issues.Err())
	}
	if ast.OutputType() != cel.BoolType {
		return nil, fmt.Errorf("CEL guard must return bool, got %s", ast.OutputType())
	}
	prg, err := e.env.Program(ast, cel.CostLimit(MaxCELCostLimit))
	if err != nil {
		return nil, err
	}
	e.guardCache.Store(expr, prg)
	return prg, nil
}

func (e *Evaluator) compileRouteProgram(expr string) (cel.Program, error) {
	if len(expr) > MaxCELExprBytes {
		return nil, fmt.Errorf("CEL routing expr exceeds %d-byte cost guard", MaxCELExprBytes)
	}
	if cached, ok := e.routeCache.Load(expr); ok {
		return cached.(cel.Program), nil
	}
	ast, issues := e.env.Compile(expr)
	if issues != nil && issues.Err() != nil {
		return nil, fmt.Errorf("compile CEL routing expr: %w", issues.Err())
	}
	if ast.OutputType() != cel.StringType {
		return nil, fmt.Errorf("CEL routing expr must return string, got %s", ast.OutputType())
	}
	prg, err := e.env.Program(ast, cel.CostLimit(MaxCELCostLimit))
	if err != nil {
		return nil, err
	}
	e.routeCache.Store(expr, prg)
	return prg, nil
}

func (e *Evaluator) ValidateGuardExpr(expr string) error {
	if expr == "" {
		return nil
	}
	_, err := e.compileGuardProgram(expr)
	return err
}

func (e *Evaluator) ValidateRouteExpr(expr string) error {
	if expr == "" {
		return nil
	}
	_, err := e.compileRouteProgram(expr)
	return err
}

func (e *Evaluator) EvalGuard(expr string, ctx EvalContext) (bool, error) {
	if expr == "" {
		return true, nil
	}
	prg, err := e.compileGuardProgram(expr)
	if err != nil {
		return false, err
	}
	out, _, err := prg.Eval(ctx.activation())
	if err != nil {
		return false, err
	}
	b, ok := out.Value().(bool)
	if !ok {
		return false, fmt.Errorf("unexpected CEL guard output %T", out.Value())
	}
	return b, nil
}

func (e *Evaluator) EvalTeamRoute(expr string, ctx EvalContext) (string, error) {
	if expr == "" {
		return "", nil
	}
	prg, err := e.compileRouteProgram(expr)
	if err != nil {
		return "", err
	}
	out, _, err := prg.Eval(ctx.activation())
	if err != nil {
		return "", err
	}
	s, _ := out.Value().(string)
	return s, nil
}

func (e *Evaluator) compilePriorityProgram(expr string) (cel.Program, error) {
	if len(expr) > MaxCELExprBytes {
		return nil, fmt.Errorf("CEL priority expr exceeds %d-byte cost guard", MaxCELExprBytes)
	}
	if cached, ok := e.prioCache.Load(expr); ok {
		return cached.(cel.Program), nil
	}
	ast, issues := e.env.Compile(expr)
	if issues != nil && issues.Err() != nil {
		return nil, fmt.Errorf("compile CEL priority expr: %w", issues.Err())
	}
	if ast.OutputType() != cel.IntType {
		return nil, fmt.Errorf("CEL priority expr must return int, got %s", ast.OutputType())
	}
	prg, err := e.env.Program(ast, cel.CostLimit(MaxCELCostLimit))
	if err != nil {
		return nil, err
	}
	e.prioCache.Store(expr, prg)
	return prg, nil
}

func (e *Evaluator) ValidatePriorityExpr(expr string) error {
	if expr == "" {
		return nil
	}
	_, err := e.compilePriorityProgram(expr)
	return err
}

func (e *Evaluator) EvalPriorityCalc(expr string, ctx EvalContext) (int32, error) {
	if expr == "" {
		return 0, nil
	}
	prg, err := e.compilePriorityProgram(expr)
	if err != nil {
		return 0, err
	}
	out, _, err := prg.Eval(ctx.activation())
	if err != nil {
		return 0, err
	}
	v, ok := out.Value().(int64)
	if !ok {
		return 0, fmt.Errorf("unexpected CEL priority output %T", out.Value())
	}
	if v < 1 {
		v = 1
	}
	if v > 5 {
		v = 5
	}
	return int32(v), nil
}
