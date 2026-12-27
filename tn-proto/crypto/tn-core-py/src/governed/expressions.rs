//! Attach dependencies at the field boundary before Python can consume a value.
use super::data::PyData;
use super::inputs::Inputs;
use super::numbers::PyNumber;
use super::strings::PyText;
use super::{calculation, codec, guard};
use pyo3::exceptions::{PyAttributeError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyDict, PyFloat, PyInt, PyList, PyString, PyTuple};
use serde_json::{Map, Value};

pub(super) fn read<'py>(
    py: Python<'py>,
    data: &PyData,
    name: &str,
    attribute: bool,
) -> PyResult<Bound<'py, PyAny>> {
    guard(|| {
        let current = data.locked()?;
        let inputs = Inputs::capture(data, &current)?;
        let value = current
            .group(&data.default_group)
            .and_then(|fields| fields.get(name))
            .cloned();
        drop(current);
        let tracked = calculation::observe_field(py, &inputs)?;
        let value = value.ok_or_else(|| {
            if attribute {
                PyAttributeError::new_err(name.to_owned())
            } else {
                PyValueError::new_err(format!("no field {name:?} in the primary group"))
            }
        })?;
        if tracked && !value.is_number() {
            // Containers are independent copies; Python can modify them without editing the source.
            return codec::to_python(py, &value);
        }
        match value {
            Value::Number(_) => Ok(Bound::new(py, PyNumber { value, inputs })?.into_any()),
            Value::String(value) => Ok(Bound::new(py, PyText { value, inputs })?.into_any()),
            _ => Err(PyTypeError::new_err(
                "read conditions and containers inside work.release(function, *args)",
            )),
        }
    })
}

// Bound allocation when Python aliases expand into a tree of JSON values.
pub(super) const MAX_EXPANSION: usize = 64 * 1024 * 1024;

pub(super) struct ResultFields {
    inputs: Option<Inputs>,
    tracked: bool,
    remaining: usize,
}

impl ResultFields {
    pub fn collect(
        value: &Bound<'_, PyAny>,
        inputs: Option<Inputs>,
    ) -> PyResult<(Inputs, Map<String, Value>)> {
        let mut output = Self {
            tracked: inputs.is_some(),
            remaining: MAX_EXPANSION,
            inputs,
        };
        let fields = if value.is_exact_instance_of::<PyDict>() {
            output.mapping(value.downcast()?, 0)?
        } else {
            Map::from_iter([("value".to_owned(), output.item(value, 0)?)])
        };
        if fields.is_empty() {
            return Err(PyTypeError::new_err("expected at least one result field"));
        }
        let inputs = output
            .inputs
            .ok_or_else(|| PyTypeError::new_err("missing signed inputs"))?;
        Ok((inputs, fields))
    }

    fn reserve(&mut self, bytes: usize) -> PyResult<()> {
        self.remaining = self.remaining.checked_sub(bytes).ok_or_else(|| {
            PyValueError::new_err("expanded result exceeds the 64 MiB calculation budget")
        })?;
        Ok(())
    }

    fn include(&mut self, inputs: &Inputs) -> PyResult<()> {
        match &mut self.inputs {
            Some(all) => all.extend(inputs)?,
            None => self.inputs = Some(inputs.clone()),
        }
        Ok(())
    }

    fn mapping(&mut self, dict: &Bound<'_, PyDict>, depth: usize) -> PyResult<Map<String, Value>> {
        let mut fields = Map::new();
        for (key, item) in dict.iter() {
            if !key.is_exact_instance_of::<PyString>() {
                return Err(PyTypeError::new_err("result keys must be strings"));
            }
            let name = key.extract::<String>()?;
            self.reserve(name.len())?;
            fields.insert(name, self.item(&item, depth + 1)?);
        }
        Ok(fields)
    }

    fn item(&mut self, value: &Bound<'_, PyAny>, depth: usize) -> PyResult<Value> {
        codec::check_depth(depth)?;
        self.reserve(std::mem::size_of::<Value>())?;
        if !self.tracked
            && (value.is_exact_instance_of::<PyList>()
                || value.is_exact_instance_of::<PyTuple>()
                || value.is_exact_instance_of::<PyDict>())
            && value.is_empty()?
        {
            return Err(PyTypeError::new_err(
                "empty containers require a tracked calculation",
            ));
        }
        if let Ok(number) = value.downcast::<PyNumber>() {
            self.include(&number.get().inputs)?;
            return Ok(number.get().value.clone());
        }
        if let Ok(text) = value.downcast::<PyText>() {
            self.reserve(text.get().value.len())?;
            self.include(&text.get().inputs)?;
            return Ok(Value::String(text.get().value.clone()));
        }
        if value.is_exact_instance_of::<PyDict>() {
            return self.mapping(value.downcast()?, depth).map(Value::Object);
        }
        if value.is_exact_instance_of::<PyList>() || value.is_exact_instance_of::<PyTuple>() {
            return value
                .try_iter()?
                .map(|v| self.item(&v?, depth + 1))
                .collect::<PyResult<Vec<_>>>()
                .map(Value::Array);
        }
        if self.tracked && value.is_exact_instance_of::<PyString>() {
            let item = value.extract::<String>()?;
            self.reserve(item.len())?;
            return Ok(Value::String(item));
        }
        if self.tracked
            && (value.is_none()
                || value.is_exact_instance_of::<PyBool>()
                || value.is_exact_instance_of::<PyInt>()
                || value.is_exact_instance_of::<PyFloat>())
        {
            return codec::to_json(value, depth);
        }
        Err(PyTypeError::new_err(
            "a result requires governed values or a tracked JSON calculation",
        ))
    }
}
