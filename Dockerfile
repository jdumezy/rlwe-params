FROM sagemath/sagemath:10.9@sha256:e068670ae5863b54b2550e72437ec637b0283acb0dc712c8584c124dbf44e667

USER root
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /work /home/sage/rlwe-params \
    && chown sage:sage /work /home/sage/rlwe-params

USER sage
WORKDIR /home/sage/rlwe-params
COPY --chown=sage:sage pyproject.toml README.md LICENSE ./
COPY --chown=sage:sage rlwe_params ./rlwe_params
ENV RLWE_PARAMS_BACKENDS=/home/sage/backends
RUN sage -python -m pip install --no-deps --no-build-isolation . \
    && sage -python -m rlwe_params setup \
    && sage -python -c "from rlwe_params.estimators import MalbEstimator, PullesEstimator, TabOgEstimator; MalbEstimator(); TabOgEstimator(); PullesEstimator()"

WORKDIR /work
ENTRYPOINT ["sage", "-python", "-m", "rlwe_params"]
CMD ["--help"]
