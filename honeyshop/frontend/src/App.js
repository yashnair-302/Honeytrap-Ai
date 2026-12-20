import { Route, Routes } from 'react-router-dom';
import { RequireAuth } from './auth.js';
import Layout from './components/Layout.js';
import AccountSettings from './pages/AccountSettings.js';
import Dashboard from './pages/Dashboard.js';
import Home from './pages/Home.js';
import Login from './pages/Login.js';
import NotFound from './pages/NotFound.js';
import OrderDetails from './pages/OrderDetails.js';
import Orders from './pages/Orders.js';
import ProductDetails from './pages/ProductDetails.js';
import Products from './pages/Products.js';
import Profile from './pages/Profile.js';
import Register from './pages/Register.js';

export default function App() {
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route path="/" element={<Home />} />
        <Route path="/products" element={<Products />} />
        <Route path="/products/:productId" element={<ProductDetails />} />
        <Route path="/login" element={<Login />} />
        <Route path="/register" element={<Register />} />
        <Route path="/dashboard" element={<RequireAuth><Dashboard /></RequireAuth>} />
        <Route path="/orders" element={<RequireAuth><Orders /></RequireAuth>} />
        <Route path="/orders/:orderId" element={<RequireAuth><OrderDetails /></RequireAuth>} />
        <Route path="/profile" element={<RequireAuth><Profile /></RequireAuth>} />
        <Route path="/settings" element={<RequireAuth><AccountSettings /></RequireAuth>} />
        <Route path="*" element={<NotFound />} />
      </Route>
    </Routes>
  );
}
