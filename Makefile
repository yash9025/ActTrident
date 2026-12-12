.PHONY: test benchmark backend frontend

backend:
	cd backend && uvicorn app.main:app --reload --port 8000

frontend:
	cd frontend && npm run dev

test:
	python -m pytest backend/tests/test_gatehouse.py -v

benchmark:
	python benchmarks/run_benchmarks.py
