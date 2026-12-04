LATEX ?= pdflatex
FLAGS ?= -interaction=nonstopmode -halt-on-error

all: whitepaper.pdf yellowpaper.pdf

%.pdf: %.tex
	$(LATEX) $(FLAGS) $<
	$(LATEX) $(FLAGS) $<

clean:
	rm -f *.aux *.log *.out *.toc

.PHONY: all clean
