# Project decisions (locked)

## Roles
employee, hr, finance, admin

## Sensitivity levels
public < internal < confidential < restricted

## Departments
general, hr, finance, it

## Access rules
| Role     | Can read                                              |
|----------|-------------------------------------------------------|
| employee | public, internal                                      |
| hr       | public, internal, hr-department confidential          |
| finance  | public, internal, finance-department confidential     |
| admin    | everything                                            |

## Ownership
- Akila: backend core, auth, database
- Teammate 2: firewall (normalizer, rules, scorer, output inspector)
- Teammate 3: RAG, documents, evaluation, frontend

## Rules
- Access control is enforced in the SQL query, never by the LLM
- Every module has pytest tests
- Nobody pushes straight to main; use branches and pull requests