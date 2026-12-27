//! Keep a reference to each operand and the revision that supplied its number.
//! The release decision sees the same object and policy versions as the calculation.
use super::data::{session, PyData, SessionState};
use super::numbers::PyNumber;
use super::{to_py, GovernedError};
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyDict, PyFloat, PyInt};
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLockReadGuard};
use tn_core::governed::DataObject;

struct Operand {
    data: PyData,
    revision: u64,
}

impl Operand {
    fn lock(&self) -> PyResult<RwLockReadGuard<'_, DataObject>> {
        let data = self.data.locked()?;
        if data.revision() != self.revision {
            return Err(GovernedError::new_err(
                "an input changed after the calculation; recalculate using its current values",
            ));
        }
        Ok(data)
    }
}

/// Share existing subexpressions when adding another term. Collect distinct
/// operands in expression order only when inspecting or publishing the result.
#[derive(Clone)]
pub(super) struct Inputs {
    first: Arc<Operand>,
    pair: Option<Arc<[Inputs; 2]>>,
}

impl Drop for Inputs {
    fn drop(&mut self) {
        // Built-in sum can produce a chain longer than the native call stack.
        let Some(root) = self.pair.take() else { return };
        let mut pending = vec![root];
        while let Some(node) = pending.pop() {
            if let Some(mut children) = Arc::into_inner(node) {
                pending.extend(children.iter_mut().filter_map(|child| child.pair.take()));
            }
        }
    }
}

impl Inputs {
    pub fn capture(data: &PyData, current: &DataObject) -> PyResult<Self> {
        session(&data.session)?;
        if current.sources().is_empty() {
            return Err(PyValueError::new_err(
                "a governed value requires a signed source",
            ));
        }
        let first = Arc::new(Operand {
            data: data.clone(),
            revision: current.revision(),
        });
        Ok(Self { first, pair: None })
    }

    pub fn check_session(&self) -> PyResult<()> {
        session(&self.first.data.session).map(|_| ())
    }

    pub fn same_session(&self, other: &SessionState) -> PyResult<()> {
        if !Arc::ptr_eq(&self.first.data.session, other) {
            return Err(PyTypeError::new_err(
                "use governed numbers from the same session",
            ));
        }
        Ok(())
    }

    pub fn extend(&mut self, other: &Self) -> PyResult<()> {
        self.same_session(&other.first.data.session)?;
        if self.first.data.default_group != other.first.data.default_group {
            return Err(PyTypeError::new_err(
                "use the same primary group for numeric inputs",
            ));
        }
        self.pair = Some(Arc::new([self.clone(), other.clone()]));
        Ok(())
    }

    pub fn lock(&self) -> PyResult<Vec<RwLockReadGuard<'_, DataObject>>> {
        let mut pending = vec![self];
        let mut visited = HashSet::new();
        let mut revisions = HashMap::new();
        let mut guards = Vec::new();
        while let Some(inputs) = pending.pop() {
            if let Some(pair) = &inputs.pair {
                if visited.insert(Arc::as_ptr(pair)) {
                    pending.extend(pair.iter().rev());
                }
                continue;
            }
            let input = &inputs.first;
            let identity = Arc::as_ptr(&input.data.inner);
            match revisions.insert(identity, input.revision) {
                Some(revision) if revision != input.revision => {
                    return Err(GovernedError::new_err("an input changed between reads"))
                }
                Some(_) => (),
                None => guards.push(input.lock()?),
            }
        }
        Ok(guards)
    }

    pub fn derive(&self, kind: Option<&str>, fields: &Map<String, Value>) -> PyResult<DataObject> {
        self.check_session()?;
        let inputs = self.lock()?;
        let (data, rest) = inputs
            .split_first()
            .ok_or_else(|| PyValueError::new_err("missing numeric input"))?;
        let additional = rest
            .iter()
            .map(|item| item.inclusion().map_err(to_py))
            .collect::<PyResult<Vec<_>>>()?;
        data.derive(
            kind.unwrap_or(data.object_type()),
            &self.first.data.default_group,
            fields,
            additional,
        )
        .map_err(to_py)
    }
}

/// Release either a working object or a calculation with signed dependencies.
pub(super) enum Output<'a> {
    Object(&'a PyData),
    Numbers(Inputs, Map<String, Value>),
}

impl<'a> Output<'a> {
    pub fn parse(value: &'a Bound<'_, PyAny>) -> PyResult<Self> {
        if let Ok(data) = value.downcast::<PyData>() {
            return Ok(Self::Object(data.get()));
        }
        Self::calculated(value, None)
    }

    /// A filter with no matches yields Python's plain zero. Only signed reads
    /// made during this invocation can supply provenance for a plain result.
    pub fn calculated(value: &Bound<'_, PyAny>, mut inputs: Option<Inputs>) -> PyResult<Self> {
        let observed = inputs.is_some();
        let mut fields = Map::new();
        let mut add = |key: String, item: &Bound<'_, PyAny>| -> PyResult<()> {
            let scalar = if let Ok(number) = item.downcast::<PyNumber>() {
                let number = number.get();
                match &mut inputs {
                    Some(all) => all.extend(&number.inputs)?,
                    None => inputs = Some(number.inputs.clone()),
                }
                number.value.clone()
            } else if observed
                && (item.is_exact_instance_of::<PyInt>()
                    || item.is_exact_instance_of::<PyFloat>()
                    || item.is_exact_instance_of::<PyBool>())
            {
                super::codec::to_json(item, 0)?
            } else {
                return Err(PyTypeError::new_err(
                    "a result requires a governed number or signed calculation inputs",
                ));
            };
            fields.insert(key, scalar);
            Ok(())
        };
        if let Ok(dict) = value.downcast::<PyDict>() {
            for (key, item) in dict.iter() {
                add(key.extract()?, &item)?;
            }
        } else {
            add("value".to_owned(), value)?;
        }
        if fields.is_empty() {
            return Err(PyTypeError::new_err("expected at least one result field"));
        }
        Ok(Self::Numbers(
            inputs.ok_or_else(|| PyTypeError::new_err("missing signed inputs"))?,
            fields,
        ))
    }

    pub fn prepare(&self, publisher: &SessionState, kind: Option<&str>) -> PyResult<DataObject> {
        match self {
            Self::Object(data) => data.read(),
            Self::Numbers(inputs, fields) => {
                inputs.same_session(publisher)?;
                let kind = kind.ok_or_else(|| {
                    PyTypeError::new_err("numeric release requires an output object_type")
                })?;
                inputs.derive(Some(kind), fields)
            }
        }
    }
}
