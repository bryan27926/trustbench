.PHONY: validate test run demo check

validate:
	python3 -m trustbench validate

test:
	python3 -m unittest discover -s tests -v

run:
	python3 -m trustbench run --agent naive --agent naive+gate --agent paranoid --agent guarded --out results/

demo:
	python3 -m trustbench demo

check: validate test
