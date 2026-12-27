//! Ordinary Python numeric operators retain the signed inputs of the expression.
use super::data::{self, PyData, PySource};
use super::dataset::PyDatasetBinding;
use super::inputs::Inputs;
use super::objects::PyGovernance;
use super::{codec, guard};
use pyo3::basic::CompareOp;
use pyo3::exceptions::{PyAttributeError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyFloat, PyInt};
use serde_json::{Map, Value};

/// An unpublished calculation. Use a workflow or session to publish its result.
#[pyclass(frozen, module = "tn.governed", name = "GovernedNumber")]
pub(super) struct PyNumber {
    pub value: Value,
    pub inputs: Inputs,
}

impl PyNumber {
    pub fn read<'py>(
        py: Python<'py>,
        data: &PyData,
        name: &str,
        attribute: bool,
    ) -> PyResult<Bound<'py, PyAny>> {
        guard(|| {
            let current = data.locked()?;
            let value = current
                .group(&data.default_group)
                .and_then(|group| group.get(name));
            let inputs = Inputs::capture(data, &current)?;
            let scalar = match value {
                Some(v @ (Value::Number(_) | Value::Bool(_) | Value::String(_) | Value::Null)) => {
                    Ok(v.clone())
                }
                Some(_) => Err(PyTypeError::new_err("expected a scalar field")),
                None if attribute => Err(PyAttributeError::new_err(name.to_owned())),
                None => Err(PyValueError::new_err(format!(
                    "no field {name:?} in the primary group"
                ))),
            };
            drop(current);
            match scalar {
                Ok(value) if !value.is_number() => {
                    super::calculation::observe(py, &inputs)?;
                    codec::to_python(py, &value)
                }
                result => {
                    super::calculation::observe_field(py, &inputs)?;
                    let number = Self {
                        value: result?,
                        inputs,
                    };
                    Ok(Bound::new(py, number)?.into_any())
                }
            }
        })
    }

    fn result(inputs: Inputs, value: &Bound<'_, PyAny>) -> PyResult<Self> {
        let value = codec::to_json(value, 0)?;
        Ok(Self { value, inputs })
    }

    fn operands<'py>(
        &self,
        other: &Bound<'py, PyAny>,
    ) -> PyResult<(Inputs, Bound<'py, PyAny>, Bound<'py, PyAny>)> {
        self.inputs.check_session()?;
        let mut inputs = self.inputs.clone();
        let a = codec::to_python(other.py(), &self.value)?;
        let b = if let Ok(number) = other.downcast::<Self>() {
            inputs.extend(&number.get().inputs)?;
            codec::to_python(other.py(), &number.get().value)?
        } else if other.is_exact_instance_of::<PyInt>() || other.is_exact_instance_of::<PyFloat>() {
            codec::to_json(other, 0)?;
            other.clone()
        } else {
            return Err(PyTypeError::new_err(
                "expected an integer, float or governed number",
            ));
        };
        Ok((inputs, a, b))
    }

    fn binary<'py>(
        &self,
        other: &Bound<'py, PyAny>,
        reverse: bool,
        calculate: impl FnOnce(&Bound<'py, PyAny>, &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyAny>>,
    ) -> PyResult<Self> {
        guard(|| {
            let (inputs, a, b) = self.operands(other)?;
            let result = if reverse {
                calculate(&b, &a)
            } else {
                calculate(&a, &b)
            }?;
            Self::result(inputs, &result)
        })
    }
}

#[pymethods]
impl PyNumber {
    fn __add__(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        self.binary(other, false, |a, b| a.add(b))
    }
    fn __radd__(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        self.binary(other, true, |a, b| a.add(b))
    }
    fn __sub__(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        self.binary(other, false, |a, b| a.sub(b))
    }
    fn __rsub__(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        self.binary(other, true, |a, b| a.sub(b))
    }
    fn __mul__(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        self.binary(other, false, |a, b| a.mul(b))
    }
    fn __rmul__(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        self.binary(other, true, |a, b| a.mul(b))
    }
    fn __truediv__(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        self.binary(other, false, |a, b| a.div(b))
    }
    fn __rtruediv__(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        self.binary(other, true, |a, b| a.div(b))
    }
    fn __floordiv__(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        self.binary(other, false, |a, b| a.floor_div(b))
    }
    fn __rfloordiv__(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        self.binary(other, true, |a, b| a.floor_div(b))
    }
    fn __mod__(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        self.binary(other, false, |a, b| a.rem(b))
    }
    fn __rmod__(&self, other: &Bound<'_, PyAny>) -> PyResult<Self> {
        self.binary(other, true, |a, b| a.rem(b))
    }
    fn __pos__(&self) -> PyResult<Self> {
        self.inputs.check_session()?;
        Ok(Self {
            inputs: self.inputs.clone(),
            value: self.value.clone(),
        })
    }
    #[pyo3(signature = (ndigits=None))]
    fn __round__(&self, py: Python<'_>, ndigits: Option<i32>) -> PyResult<Self> {
        self.inputs.check_session()?;
        let value = codec::to_python(py, &self.value)?;
        let rounded = match ndigits {
            Some(digits) => value.call_method1("__round__", (digits,))?,
            None => value.call_method0("__round__")?,
        };
        Self::result(self.inputs.clone(), &rounded)
    }
    fn __neg__(&self, py: Python<'_>) -> PyResult<Self> {
        self.inputs.check_session()?;
        Self::result(
            self.inputs.clone(),
            &codec::to_python(py, &self.value)?.neg()?,
        )
    }
    fn __abs__(&self, py: Python<'_>) -> PyResult<Self> {
        self.inputs.check_session()?;
        Self::result(
            self.inputs.clone(),
            &codec::to_python(py, &self.value)?.abs()?,
        )
    }
    fn __bool__(&self, py: Python<'_>) -> PyResult<bool> {
        super::calculation::observe(py, &self.inputs)?;
        codec::to_python(py, &self.value)?.is_truthy()
    }
    fn __richcmp__(&self, other: &Bound<'_, PyAny>, op: CompareOp) -> PyResult<bool> {
        guard(|| {
            let (inputs, a, b) = self.operands(other)?;
            super::calculation::observe(other.py(), &inputs)?;
            a.rich_compare(&b, op)?.is_truthy()
        })
    }
    fn __repr__(&self) -> &'static str {
        "GovernedNumber(...)"
    }

    #[getter]
    fn sources(&self) -> PyResult<Vec<PySource>> {
        Ok(data::sources(&self.inputs.derive(None, &Map::new())?))
    }
    #[getter]
    fn policies(&self) -> PyResult<Vec<PyGovernance>> {
        data::policies(&self.inputs.derive(None, &Map::new())?)
    }
    #[getter]
    fn dataset_bindings(&self) -> PyResult<Vec<PyDatasetBinding>> {
        data::dataset_bindings(&self.inputs.derive(None, &Map::new())?)
    }
}
