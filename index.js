const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const db = require('./db');
const PORT = process.env.PORT || 3000;

const app = express();
app.use(express.json());
app.use(cors());
app.use(express.static('public'));

const SECRET = "genz_secret";

// ================= AUTH =================
function auth(req, res, next) {
  const token = req.headers['authorization'];
  if (!token) return res.status(403).json({ message: "No token" });

  jwt.verify(token, SECRET, (err, user) => {
    if (err) return res.status(403).json({ message: "Invalid token" });
    req.user = user;
    next();
  });
}

function isAdmin(req, res, next) {
  if (req.user.role !== 'admin') {
    return res.status(403).json({ message: "Akses ditolak" });
  }
  next();
}


// ================= REGISTER =================
app.post('/register', async (req, res) => {
  const { username, password, role } = req.body;

  const hash = await bcrypt.hash(password, 10);

  db.query(
    "INSERT INTO users(username,password,role) VALUES(?,?,?)",
    [username, hash, role || 'user'],
    (err) => {
      if (err) return res.json(err);
      res.json({ message: "User created" });
    }
  );
});


// ================= LOGIN =================
app.post('/login', (req, res) => {
  const { username, password } = req.body;

  db.query("SELECT * FROM users WHERE username=?", [username], async (err, result) => {
    if (result.length === 0) return res.json({ message: "User tidak ada" });

    const user = result[0];
    const valid = await bcrypt.compare(password, user.password);

    if (!valid) return res.json({ message: "Password salah" });

    const token = jwt.sign(
      { id: user.id, role: user.role },
      SECRET
    );

    res.json({ token });
  });
});


// ================= DASHBOARD =================
app.get('/dashboard', auth, (req, res) => {
  db.query("SELECT * FROM production", (err1, production) => {
    db.query("SELECT * FROM transactions", (err2, transactions) => {
      db.query("SELECT * FROM stock", (err3, stock) => {

        res.json({
          production,
          transactions,
          stock
        });

      });
    });
  });
});


// ================= PRODUCTION =================
app.post('/production', auth, (req, res) => {
  const { product_name, quantity } = req.body;

  db.query(
    "INSERT INTO production(product_name, quantity) VALUES(?,?)",
    [product_name, quantity],
    (err) => {
      if (err) return res.json(err);
      res.json({ message: "Production added" });
    }
  );
});

app.put('/production/:id', auth, isAdmin, (req, res) => {
  const { id } = req.params;
  const { product_name, quantity } = req.body;

  db.query(
    "UPDATE production SET product_name=?, quantity=? WHERE id=?",
    [product_name, quantity, id],
    (err) => {
      if (err) return res.json(err);
      res.json({ message: "Production updated" });
    }
  );
});

app.delete('/production/:id', auth, isAdmin, (req, res) => {
  const { id } = req.params;

  db.query(
    "DELETE FROM production WHERE id=?",
    [id],
    (err) => {
      if (err) return res.json(err);
      res.json({ message: "Production deleted" });
    }
  );
});

// ================= TRANSACTION =================
app.post('/transaction', auth, (req, res) => {
  const { type, amount } = req.body;

  db.query(
    "INSERT INTO transactions(type, amount) VALUES(?,?)",
    [type, amount],
    (err) => {
      if (err) return res.json(err);
      res.json({ message: "Transaction added" });
    }
  );
});

app.put('/transaction/:id', auth, isAdmin, (req, res) => {
  const { id } = req.params;
  const { type, amount } = req.body;

  db.query(
    "UPDATE transactions SET type=?, amount=? WHERE id=?",
    [type, amount, id],
    (err) => {
      if (err) return res.json(err);
      res.json({ message: "Transaction updated" });
    }
  );
});

app.delete('/transaction/:id', auth, isAdmin, (req, res) => {
  const { id } = req.params;

  db.query(
    "DELETE FROM transactions WHERE id=?",
    [id],
    (err) => {
      if (err) return res.json(err);
      res.json({ message: "Transaction deleted" });
    }
  );
});

// ================= STOCK =================
app.post('/stock', auth, (req, res) => {
  const { item_name, quantity } = req.body;

  db.query(
    "INSERT INTO stock(item_name, quantity) VALUES(?,?)",
    [item_name, quantity],
    (err) => {
      if (err) return res.json(err);
      res.json({ message: "Stock added" });
    }
  );
});

app.put('/stock/:id', auth, isAdmin, (req, res) => {
  const { id } = req.params;
  const { item_name, quantity } = req.body;

  db.query(
    "UPDATE stock SET item_name=?, quantity=? WHERE id=?",
    [item_name, quantity, id],
    (err) => {
      if (err) return res.json(err);
      res.json({ message: "Stock updated" });
    }
  );
});

app.delete('/stock/:id', auth, isAdmin, (req, res) => {
  const { id } = req.params;

  db.query(
    "DELETE FROM stock WHERE id=?",
    [id],
    (err) => {
      if (err) return res.json(err);
      res.json({ message: "Stock deleted" });
    }
  );
});

app.listen(3000, () => {
  console.log("Server running http://localhost:3000");
});

app.listen(PORT, () => {
  console.log("Server running");
});
