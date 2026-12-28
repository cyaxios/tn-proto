use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use tn_policy::Evaluator;

#[pyclass(frozen, module = "tn._native")]
pub(super) struct PolicyEvaluator(Evaluator);

fn denied(err: tn_policy::Error) -> PyErr {
    PyValueError::new_err(err.to_string())
}

#[pymethods]
impl PolicyEvaluator {
    #[new]
    #[pyo3(signature = (wasm, data, entrypoint=None))]
    fn new(py: Python<'_>, wasm: &[u8], data: &[u8], entrypoint: Option<&str>) -> PyResult<Self> {
        py.allow_threads(|| Evaluator::new(wasm, data, entrypoint))
            .map(Self)
            .map_err(denied)
    }

    fn decide(&self, py: Python<'_>, input: &[u8]) -> PyResult<String> {
        py.allow_threads(|| self.0.decide_json(input))
            .map_err(denied)
    }
}
