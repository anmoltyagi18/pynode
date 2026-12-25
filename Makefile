.PHONY: test vectors dry-run
test:
	python -m unittest discover -s tests -v
vectors:
	python -m scriptlab vectors vectors/sample_core_format.json
dry-run:
	python -m scriptlab fuzz --dry-run --count 500 --seed 1
