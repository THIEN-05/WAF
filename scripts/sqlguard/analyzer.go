package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
)

type violation struct {
	file, function, reason string
	line                   int
}

func analyzeSource(filename string, src []byte) ([]violation, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filename, src, 0)
	if err != nil {
		return nil, err
	}
	constants := map[string]bool{}
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {
			continue
		}
		for _, spec := range gen.Specs {
			values := spec.(*ast.ValueSpec)
			for i, name := range values.Names {
				if i < len(values.Values) && stringLiteral(values.Values[i]) {
					constants[name.Name] = true
				}
			}
		}
	}
	var found []violation
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		functionConstants := make(map[string]bool, len(constants))
		for name, isStatic := range constants {
			functionConstants[name] = isStatic
		}
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			gen, ok := node.(*ast.GenDecl)
			if !ok || gen.Tok != token.CONST {
				return true
			}
			for _, spec := range gen.Specs {
				values := spec.(*ast.ValueSpec)
				for i, name := range values.Names {
					if i < len(values.Values) && stringLiteral(values.Values[i]) {
						functionConstants[name.Name] = true
					}
				}
			}
			return true
		})
		staticVars := map[string]bool{}
		assigned := map[string]bool{}
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			assignment, ok := node.(*ast.AssignStmt)
			if !ok {
				return true
			}
			for i, lhs := range assignment.Lhs {
				id, ok := lhs.(*ast.Ident)
				if !ok {
					continue
				}
				previouslyAssigned := assigned[id.Name]
				assigned[id.Name] = true
				if assignment.Tok == token.ADD_ASSIGN || assignment.Tok == token.SUB_ASSIGN || len(assignment.Rhs) != len(assignment.Lhs) {
					staticVars[id.Name] = false
					continue
				}
				valueIsStatic := staticExpr(assignment.Rhs[i], functionConstants, staticVars)
				if previouslyAssigned {
					staticVars[id.Name] = staticVars[id.Name] && valueIsStatic
				} else {
					staticVars[id.Name] = valueIsStatic
				}
			}
			return true
		})
		for name := range assigned {
			if !staticVars[name] {
				staticVars[name] = false
			}
		}
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			method, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			name := method.Sel.Name
			if name == "CopyFrom" {
				if len(call.Args) < 3 || !staticIdentifier(call.Args[1], functionConstants, staticVars) || !staticStrings(call.Args[2], functionConstants, staticVars) {
					found = append(found, violation{file: filename, function: fn.Name.Name, line: fset.Position(call.Pos()).Line, reason: "CopyFrom table and columns must be static identifiers"})
				}
				return true
			}
			if name != "Exec" && name != "ExecContext" && name != "Query" && name != "QueryContext" && name != "QueryRow" && name != "QueryRowContext" && name != "Queue" {
				return true
			}
			if len(call.Args) == 0 {
				return true // net/url.Values.Query has no SQL statement argument.
			}
			queryIndex := 0
			if len(call.Args) > 1 && (name == "ExecContext" || name == "QueryContext" || name == "QueryRowContext" || isContextArg(call.Args[0])) {
				queryIndex = 1
			}
			if len(call.Args) <= queryIndex || !staticExpr(call.Args[queryIndex], functionConstants, staticVars) {
				found = append(found, violation{file: filename, function: fn.Name.Name, line: fset.Position(call.Pos()).Line, reason: name + " query argument must be a static string"})
			}
			return true
		})
	}
	return found, nil
}

func isContextArg(expr ast.Expr) bool {
	id, ok := expr.(*ast.Ident)
	return ok && (id.Name == "ctx" || id.Name == "context")
}

func stringLiteral(expr ast.Expr) bool {
	lit, ok := expr.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return false
	}
	_, err := strconv.Unquote(lit.Value)
	return err == nil
}

func staticExpr(expr ast.Expr, constants, variables map[string]bool) bool {
	switch node := expr.(type) {
	case *ast.BasicLit:
		return stringLiteral(node)
	case *ast.Ident:
		return constants[node.Name] || variables[node.Name]
	default:
		return false
	}
}

func staticIdentifier(expr ast.Expr, constants, variables map[string]bool) bool {
	if staticExpr(expr, constants, variables) {
		return true
	}
	composite, ok := expr.(*ast.CompositeLit)
	if !ok {
		return false
	}
	for _, element := range composite.Elts {
		if !staticExpr(element, constants, variables) {
			return false
		}
	}
	return true
}

func staticStrings(expr ast.Expr, constants, variables map[string]bool) bool {
	if staticExpr(expr, constants, variables) {
		return true
	}
	composite, ok := expr.(*ast.CompositeLit)
	if !ok {
		return false
	}
	for _, element := range composite.Elts {
		if !staticExpr(element, constants, variables) {
			return false
		}
	}
	return true
}
